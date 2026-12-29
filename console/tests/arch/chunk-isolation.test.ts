import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const archDir = path.dirname(fileURLToPath(import.meta.url))
const consoleDir = path.resolve(archDir, '../..')

describe('Arch Guard 08: Vite/Rolldown per-domain chunk isolation & pure-static export', () => {
  it('verifies built output splits domain-* chunks without eager cross-domain entry imports or monolithic dk-ui bundle', () => {
    const publicDir = path.join(consoleDir, '.output', 'public')
    const nuxtOutDir = path.join(publicDir, '_nuxt')
    if (!fs.existsSync(nuxtOutDir)) {
      return
    }
    const files = fs.readdirSync(nuxtOutDir).filter(f => f.endsWith('.js'))
    const domainChunks = files.filter(f => f.startsWith('domain-'))
    expect(domainChunks.length).toBeGreaterThan(0)
    expect(files.filter(f => f.startsWith('dk-ui-'))).toEqual([])
    expect(fs.existsSync(path.join(publicDir, '200.html')) || fs.existsSync(path.join(publicDir, 'index.html'))).toBe(true)

    const eagerImports: string[] = []
    const re = /\bimport\b(?!\s*\()(?:[^;'"]|\r|\n)*?['"]\.\/(domain-[^'"]+\.js)['"]/g
    for (const file of files) {
      if (file.startsWith('domain-')) continue
      const code = fs.readFileSync(path.join(nuxtOutDir, file), 'utf8')
      for (const m of code.matchAll(re)) {
        eagerImports.push(`${file} -> ${m[1]}`)
      }
    }
    expect(eagerImports).toEqual([])
  })
})
