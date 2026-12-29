import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { CONSOLE_LOCALES } from '~/sdk'
import { describe, expect, it } from 'vitest'

const archDir = path.dirname(fileURLToPath(import.meta.url))
const consoleDir = path.resolve(archDir, '../..')

function flattenKeys(obj: Record<string, unknown>, prefix = '', out: Record<string, string> = {}): Record<string, string> {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k
    if (typeof v === 'string') out[key] = v
    else if (v && typeof v === 'object' && !Array.isArray(v)) flattenKeys(v as Record<string, unknown>, key, out)
  }
  return out
}

function extractPlaceholders(str: string): string[] {
  const found = new Set<string>()
  for (const m of str.matchAll(/\{([a-zA-Z0-9_]+)\}/g)) {
    if (m[1]) found.add(m[1])
  }
  return [...found].toSorted()
}

describe('Arch Guard 05: Bilingual (zh-Hans / en) i18n parity & namespace isolation', () => {
  it('verifies every platform/* and domains/* locales/ has identical keys, placeholders, and module prefix', () => {
    const violations: string[] = []
    for (const group of ['platform', 'domains']) {
      const groupDir = path.join(consoleDir, group)
      for (const entry of fs.readdirSync(groupDir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue
        const localesDir = path.join(groupDir, entry.name, 'locales')
        if (!fs.existsSync(localesDir)) {
          violations.push(`${group}/${entry.name}: missing locales/`)
          continue
        }
        const loaded: Record<string, Record<string, string>> = {}
        for (const loc of CONSOLE_LOCALES) {
          const p = path.join(localesDir, `${loc}.json`)
          if (!fs.existsSync(p)) {
            violations.push(`${group}/${entry.name}/locales/${loc}.json: missing`)
            continue
          }
          loaded[loc] = flattenKeys(JSON.parse(fs.readFileSync(p, 'utf8')) as Record<string, unknown>)
        }
        const base = loaded.en
        if (!base) continue
        const baseKeys = Object.keys(base).toSorted()
        for (const key of baseKeys) {
          if (!key.startsWith(`${entry.name}.`)) {
            violations.push(`${group}/${entry.name}: key "${key}" must start with "${entry.name}."`)
          }
        }
        for (const loc of CONSOLE_LOCALES) {
          if (loc === 'en' || !loaded[loc]) continue
          const locMap = loaded[loc]!
          const locKeys = Object.keys(locMap).toSorted()
          if (JSON.stringify(locKeys) !== JSON.stringify(baseKeys)) {
            violations.push(`${group}/${entry.name}/locales/${loc}.json key drift`)
            continue
          }
          for (const key of baseKeys) {
            if (JSON.stringify(extractPlaceholders(base[key]!)) !== JSON.stringify(extractPlaceholders(locMap[key]!))) {
              violations.push(`${group}/${entry.name}/locales/${loc}.json placeholder mismatch at "${key}"`)
            }
          }
        }
      }
    }
    expect(violations).toEqual([])
  })
})
