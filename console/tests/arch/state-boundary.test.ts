import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const archDir = path.dirname(fileURLToPath(import.meta.url))
const consoleDir = path.resolve(archDir, '../..')

function findStoreFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return []
  const out: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.nuxt' || entry.name === '.output') continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...findStoreFiles(full))
    else if (full.replaceAll('\\', '/').includes('/stores/') && (entry.name.endsWith('.ts') || entry.name.endsWith('.js'))) {
      out.push(full)
    }
  }
  return out
}

describe('Arch Guard 04: State boundary (zero network SDK imports inside Pinia stores)', () => {
  it('ensures stores/ never import ~/sdk, ofetch, or call useApiClient()', () => {
    const files = [
      ...findStoreFiles(path.join(consoleDir, 'app')),
      ...findStoreFiles(path.join(consoleDir, 'platform')),
      ...findStoreFiles(path.join(consoleDir, 'domains')),
    ]
    const violations: string[] = []
    for (const f of files) {
      const src = fs.readFileSync(f, 'utf8')
      if (/from\s+['"](?:~\/sdk(?:\/[^'"]*)?|ofetch)['"]/.test(src) || /\buseApiClient\s*\(/.test(src)) {
        violations.push(path.relative(consoleDir, f))
      }
    }
    expect(violations).toEqual([])
  })
})
