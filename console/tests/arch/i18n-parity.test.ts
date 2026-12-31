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

function findDuplicateJsonKeys(raw: string): string[] {
  const duplicates: string[] = []
  const stack: Array<{ seen: Set<string>; path: string }> = []
  let i = 0
  let pendingKey: string | null = null

  function readString(): string {
    i += 1 // skip opening quote
    let out = ''
    while (i < raw.length) {
      const ch = raw[i]!
      if (ch === '\\') {
        out += raw.slice(i, i + 2)
        i += 2
        continue
      }
      if (ch === '"') {
        i += 1
        return out
      }
      out += ch
      i += 1
    }
    return out
  }

  while (i < raw.length) {
    const ch = raw[i]!
    if (ch === '"') {
      const str = readString()
      let j = i
      while (j < raw.length && /\s/.test(raw[j]!)) j += 1
      if (raw[j] === ':') {
        const frame = stack[stack.length - 1]
        if (frame) {
          const full = frame.path ? `${frame.path}.${str}` : str
          if (frame.seen.has(str)) {
            duplicates.push(full)
          } else {
            frame.seen.add(str)
          }
          pendingKey = full
        }
        i = j + 1
        continue
      }
      pendingKey = null
      continue
    }
    if (ch === '{') {
      stack.push({ seen: new Set<string>(), path: pendingKey ?? '' })
      pendingKey = null
    } else if (ch === '}') {
      stack.pop()
      pendingKey = null
    } else if (ch === ',' || ch === '[' || ch === ']') {
      pendingKey = null
    }
    i += 1
  }
  return duplicates
}

function walkVueFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walkVueFiles(full, out)
    else if (entry.isFile() && entry.name.endsWith('.vue')) out.push(full)
  }
  return out
}

describe('Arch Guard 05: Bilingual (zh-Hans / en) i18n parity, duplicate-key & zero-hardcoded-CJK isolation', () => {
  it('verifies every platform/* and domains/* locales/ has no duplicate keys, identical keys, placeholders, and module prefix', () => {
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
          const raw = fs.readFileSync(p, 'utf8')
          for (const dup of findDuplicateJsonKeys(raw)) {
            violations.push(`${group}/${entry.name}/locales/${loc}.json: duplicate JSON key "${dup}"`)
          }
          loaded[loc] = flattenKeys(JSON.parse(raw) as Record<string, unknown>)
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
    const overlayDir = path.join(consoleDir, 'platform', 'i18n', 'locales', 'domains')
    if (fs.existsSync(overlayDir)) {
      const names = new Set<string>()
      for (const file of fs.readdirSync(overlayDir)) {
        const m = /^([a-z0-9-]+)\.(en|zh-Hans)\.json$/.exec(file)
        if (m?.[1]) names.add(m[1])
      }
      for (const name of [...names].toSorted()) {
        const loaded: Record<string, Record<string, string>> = {}
        for (const loc of CONSOLE_LOCALES) {
          const p = path.join(overlayDir, `${name}.${loc}.json`)
          if (!fs.existsSync(p)) {
            violations.push(`platform/i18n/locales/domains/${name}.${loc}.json: missing`)
            continue
          }
          const raw = fs.readFileSync(p, 'utf8')
          for (const dup of findDuplicateJsonKeys(raw)) {
            violations.push(`platform/i18n/locales/domains/${name}.${loc}.json: duplicate JSON key "${dup}"`)
          }
          loaded[loc] = flattenKeys(JSON.parse(raw) as Record<string, unknown>)
        }
        const base = loaded.en
        if (!base) continue
        const baseKeys = Object.keys(base).toSorted()
        for (const loc of CONSOLE_LOCALES) {
          if (loc === 'en' || !loaded[loc]) continue
          const locMap = loaded[loc]!
          const locKeys = Object.keys(locMap).toSorted()
          if (JSON.stringify(locKeys) !== JSON.stringify(baseKeys)) {
            violations.push(`platform/i18n/locales/domains/${name}.${loc}.json key drift`)
            continue
          }
          for (const key of baseKeys) {
            if (JSON.stringify(extractPlaceholders(base[key]!)) !== JSON.stringify(extractPlaceholders(locMap[key]!))) {
              violations.push(`platform/i18n/locales/domains/${name}.${loc}.json placeholder mismatch at "${key}"`)
            }
          }
        }
      }
    }
    expect(violations).toEqual([])
  })

  it('rejects hardcoded CJK strings inside domains/**/*.vue (enforcing useConsoleI18n)', () => {
    const violations: string[] = []
    for (const file of walkVueFiles(path.join(consoleDir, 'domains'))) {
      const rel = path.relative(consoleDir, file).replace(/\\/g, '/')
      const content = fs
        .readFileSync(file, 'utf8')
        .replace(/<!--[\s\S]*?-->/g, '')
        .replace(/\/\*[\s\S]*?\*\//g, '')
      const lines = content.split(/\r?\n/)
      lines.forEach((line, idx) => {
        const trimmed = line.trim()
        if (trimmed.startsWith('//')) return
        if (/[\u4E00-\u9FFF]/.test(line)) {
          violations.push(`${rel}:${idx + 1}: hardcoded CJK copy must be moved to locales/*.json`)
        }
      })
    }
    expect(violations).toEqual([])
  })

  it('verifies every static t(...) key referenced in platform/ and domains/ exists in locales', () => {
    const allKeys = new Set<string>()
    for (const group of ['platform', 'domains']) {
      const groupDir = path.join(consoleDir, group)
      for (const entry of fs.readdirSync(groupDir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue
        const p = path.join(groupDir, entry.name, 'locales', 'en.json')
        if (!fs.existsSync(p)) continue
        const flat = flattenKeys(JSON.parse(fs.readFileSync(p, 'utf8')) as Record<string, unknown>)
        for (const k of Object.keys(flat)) allKeys.add(k)
      }
    }
    const overlayDir = path.join(consoleDir, 'platform', 'i18n', 'locales', 'domains')
    if (fs.existsSync(overlayDir)) {
      for (const file of fs.readdirSync(overlayDir)) {
        if (!file.endsWith('.en.json')) continue
        const flat = flattenKeys(JSON.parse(fs.readFileSync(path.join(overlayDir, file), 'utf8')) as Record<string, unknown>)
        for (const k of Object.keys(flat)) allKeys.add(k)
      }
    }

    const violations: string[] = []
    const callRe = /\bt\(\s*['"]([a-z][a-zA-Z0-9_-]*(?:\.[a-zA-Z0-9_-]+)+)['"]/g
    for (const group of ['platform', 'domains']) {
      for (const file of walkVueFiles(path.join(consoleDir, group))) {
        const rel = path.relative(consoleDir, file).replace(/\\/g, '/')
        const content = fs.readFileSync(file, 'utf8')
        for (const m of content.matchAll(callRe)) {
          const key = m[1]!
          if (!allKeys.has(key)) {
            violations.push(`${rel}: missing i18n key "${key}"`)
          }
        }
      }
    }
    expect(violations).toEqual([])
  })
})
