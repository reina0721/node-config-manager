import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const archDir = path.dirname(fileURLToPath(import.meta.url))
const consoleDir = path.resolve(archDir, '../..')

function loadOpenApiSchemaNames(): Set<string> {
  const src = fs.readFileSync(path.join(consoleDir, 'sdk', 'generated', 'openapi.d.ts'), 'utf8')
  const start = src.indexOf('    schemas: {')
  const end = src.indexOf('    responses:', start)
  const block = src.slice(start, end > start ? end : undefined)
  const names = new Set<string>()
  for (const m of block.matchAll(/^\s{8}([A-Za-z0-9_]+):/gm)) {
    if (m[1]) names.add(m[1])
  }
  return names
}

export function detectShadowOpenApiDtos(relPath: string, source: string, schemas: ReadonlySet<string>): string[] {
  const violations: string[] = []
  if (!/\bcomponents\s*\[\s*['"]schemas['"]\s*\]/.test(source)) {
    violations.push(`${relPath}: must derive backend DTOs from OpenAPI components['schemas'] via ~/sdk`)
  }
  for (const m of source.matchAll(/export\s+(?:interface\s+([A-Za-z0-9_]+)\s*\{|type\s+([A-Za-z0-9_]+)\s*=\s*\{)/g)) {
    const name = m[1] || m[2]
    if (name && schemas.has(name)) {
      violations.push(`${relPath}: hand-copied shadow DTO "${name}" duplicates OpenAPI schema`)
    }
  }
  return violations
}

describe('Arch Guard 07: Compile-time OpenAPI contract derivation across all domains', () => {
  const schemas = loadOpenApiSchemaNames()
  const modules = [
    'platform/auth/composables/useAuth.ts',
    'platform/data/composables/useJobTracker.ts',
    'domains/overview/api/overviewApi.ts',
    'domains/access/api/accessApi.ts',
    'domains/traffic/api/trafficApi.ts',
    'domains/operations/api/operationsApi.ts',
    'domains/config/api/configApi.ts',
    'domains/system/api/systemApi.ts',
  ] as const

  it('catches hand-copied shadow DTOs (negative control) and verifies all 6 domains derive from OpenAPI', () => {
    expect(schemas.has('OverviewResponse')).toBe(true)
    expect(schemas.has('PresetsResponse')).toBe(true)
    expect(
      detectShadowOpenApiDtos('domains/sample/api.ts', `export interface OverviewResponse { version: string }`, schemas),
    ).toHaveLength(2)

    const violations: string[] = []
    for (const rel of modules) {
      const full = path.join(consoleDir, rel)
      expect(fs.existsSync(full), `Missing ${rel}`).toBe(true)
      violations.push(...detectShadowOpenApiDtos(rel, fs.readFileSync(full, 'utf8'), schemas))
    }

    const walkVue = (dir: string, out: string[] = []): string[] => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name)
        if (entry.isDirectory()) walkVue(full, out)
        else if (entry.isFile() && entry.name.endsWith('.vue')) out.push(full)
      }
      return out
    }
    for (const file of walkVue(path.join(consoleDir, 'domains'))) {
      const rel = path.relative(consoleDir, file).replace(/\\/g, '/')
      const src = fs.readFileSync(file, 'utf8')
      if (/query\.data\.value\?\.data[^;\n]*as\s*\{/.test(src)) {
        violations.push(`${rel}: inline shadow DTO cast on query.data.value?.data; use typed OpenAPI response schema instead`)
      }
    }
    expect(violations).toEqual([])
  })
})
