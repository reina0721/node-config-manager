import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const archDir = path.dirname(fileURLToPath(import.meta.url))
const consoleDir = path.resolve(archDir, '../..')

export function hasAutoImportIsolation(source: string): { componentsIsolated: boolean; importsIsolated: boolean; staticExport: boolean } {
  const clean = source.replaceAll(/\/\*[\s\S]*?\*\//g, '').replaceAll(/\/\/[^\n]*/g, '')
  return {
    componentsIsolated: /\bcomponents\s*:\s*\[\s*\]/.test(clean),
    importsIsolated: /\bimports\s*:\s*\{[^}]*\bscan\s*:\s*false\b/.test(clean),
    staticExport: /\bssr\s*:\s*false\b/.test(clean) && /baseURL\s*:\s*['"]\/nc\/['"]/.test(clean),
  }
}

describe('Arch Guard 02: Nuxt auto-import isolation & pure-static /nc/ export config', () => {
  it('enforces components:[], imports.scan:false, ssr:false, and baseURL:/nc/', () => {
    const src = fs.readFileSync(path.join(consoleDir, 'nuxt.config.ts'), 'utf8')
    expect(hasAutoImportIsolation(src)).toEqual({
      componentsIsolated: true,
      importsIsolated: true,
      staticExport: true,
    })
  })
})
