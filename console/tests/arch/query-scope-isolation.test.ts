import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const archDir = path.dirname(fileURLToPath(import.meta.url))
const consoleDir = path.resolve(archDir, '../..')

function walkDomainSourceFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return []
  const out: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.nuxt' || entry.name === '.output') continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walkDomainSourceFiles(full))
    else if (
      (entry.name.endsWith('.ts') || entry.name.endsWith('.vue'))
      && !entry.name.endsWith('.test.ts')
    ) {
      out.push(full)
    }
  }
  return out
}

function hasRawUseQuery(src: string): boolean {
  const importsRawUseQuery = /import\s*\{[^}]*\buseQuery\b[^}]*\}\s*from\s*['"]@tanstack\/vue-query['"]/.test(src)
  const callsRawUseQuery = /\buseQuery\s*(?:<[^>]*>)?\s*\(/.test(src)
  return importsRawUseQuery || callsRawUseQuery
}

describe('Arch Guard 08: Multi-node query scope isolation (useScopedQuery required in domains/)', () => {
  it('negative control: catches raw TanStack useQuery usage in domain modules', () => {
    const sample = `
      import { useQuery } from '@tanstack/vue-query'
      const q = useQuery({ queryKey: ['nodectl', 'overview'], queryFn: fetchOverview })
    `
    expect(hasRawUseQuery(sample)).toBe(true)
  })

  it('forbids raw useQuery in console/domains/** so all queries inherit active fleet peer scope', () => {
    const files = walkDomainSourceFiles(path.join(consoleDir, 'domains'))
    const violations: string[] = []
    for (const f of files) {
      const src = fs.readFileSync(f, 'utf8')
      if (hasRawUseQuery(src)) {
        violations.push(path.relative(consoleDir, f))
      }
    }
    expect(violations).toEqual([])
  })
})
