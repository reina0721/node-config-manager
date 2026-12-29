import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import {
  extractModuleSpecifiers,
  matchesPackageImport,
  readUiEncapsulatedPackages,
} from './helpers/ui-encapsulation-deps.ts'

const archDir = path.dirname(fileURLToPath(import.meta.url))
const consoleDir = path.resolve(archDir, '../..')

function walkFiles(dir: string, exts = ['.ts', '.mts', '.js', '.mjs', '.vue']): string[] {
  if (!fs.existsSync(dir)) return []
  const out: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.nuxt' || entry.name === '.output' || entry.name === 'dist') continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walkFiles(full, exts))
    else if (exts.some(ext => entry.name.endsWith(ext))) out.push(full)
  }
  return out
}

const forbiddenSdkPackages = ['vue', 'vue-router', 'nuxt', '@nuxt', 'pinia', '@tanstack']

describe('Arch Guard 01: Single-package Nuxt 4 layout & unidirectional boundaries', () => {
  const uiPrivatePackages = readUiEncapsulatedPackages(consoleDir)

  it('enforces single-package @nodectl/console with zero nested monorepo overhead', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(consoleDir, 'package.json'), 'utf8')) as { name?: string }
    expect(pkg.name).toBe('@nodectl/console')
    expect(fs.existsSync(path.join(consoleDir, 'pnpm-workspace.yaml'))).toBe(false)
    expect(fs.existsSync(path.join(consoleDir, 'packages'))).toBe(false)
    const nested = [
      ...walkFiles(path.join(consoleDir, 'ui'), ['package.json', 'nuxt.config.ts']),
      ...walkFiles(path.join(consoleDir, 'sdk'), ['package.json', 'nuxt.config.ts']),
      ...walkFiles(path.join(consoleDir, 'platform'), ['package.json', 'nuxt.config.ts']),
      ...walkFiles(path.join(consoleDir, 'domains'), ['package.json', 'nuxt.config.ts']),
    ]
    expect(nested).toEqual([])
  })

  it('ensures ui/ never imports sdk/, platform/, domains/, app/, or server/', () => {
    const violations: string[] = []
    for (const f of walkFiles(path.join(consoleDir, 'ui'))) {
      for (const s of extractModuleSpecifiers(fs.readFileSync(f, 'utf8'))) {
        if (s === '~/sdk' || s.startsWith('~/sdk/') || s.startsWith('~/platform') || s.startsWith('~/domains')) {
          violations.push(`${path.relative(consoleDir, f)} -> ${s}`)
        }
      }
    }
    expect(violations).toEqual([])
  })

  it('ensures sdk/ stays pure TypeScript without Vue/Nuxt/Pinia/TanStack or platform/domain imports', () => {
    const violations: string[] = []
    for (const f of walkFiles(path.join(consoleDir, 'sdk')).filter(p => !p.endsWith('openapi.d.ts'))) {
      for (const s of extractModuleSpecifiers(fs.readFileSync(f, 'utf8'))) {
        const isTokenTypes = s === '~/ui/tokens/types' || s === '~/ui/tokens/types.ts'
        if (
          ((s === '~/ui' || s.startsWith('~/ui/')) && !isTokenTypes)
          || s.startsWith('~/platform')
          || s.startsWith('~/domains')
          || matchesPackageImport(s, forbiddenSdkPackages)
          || matchesPackageImport(s, uiPrivatePackages)
        ) {
          violations.push(`${path.relative(consoleDir, f)} -> ${s}`)
        }
      }
    }
    expect(violations).toEqual([])
  })

  it('forbids platform/ from reverse-importing domains/', () => {
    const violations: string[] = []
    for (const f of walkFiles(path.join(consoleDir, 'platform'))) {
      for (const s of extractModuleSpecifiers(fs.readFileSync(f, 'utf8'))) {
        if (s.startsWith('~/domains') || /(?:^|\/)domains\//.test(s)) {
          violations.push(`${path.relative(consoleDir, f)} -> ${s}`)
        }
      }
    }
    expect(violations).toEqual([])
  })

  it('forbids any domain from importing sibling domains or upward app/server files', () => {
    const domainsRoot = path.join(consoleDir, 'domains')
    const domains = fs.readdirSync(domainsRoot, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => d.name)
    const violations: string[] = []
    for (const domain of domains) {
      for (const f of walkFiles(path.join(domainsRoot, domain))) {
        for (const s of extractModuleSpecifiers(fs.readFileSync(f, 'utf8'))) {
          for (const sibling of domains) {
            if (sibling === domain) continue
            if (s === `~/domains/${sibling}` || s.startsWith(`~/domains/${sibling}/`) || s.includes(`../${sibling}/`)) {
              violations.push(`${path.relative(consoleDir, f)} -> ${s}`)
            }
          }
          if (/(?:^|\/)(?:app|server)\//.test(s)) {
            violations.push(`${path.relative(consoleDir, f)} -> ${s}`)
          }
        }
      }
    }
    expect(violations).toEqual([])
  })
})
