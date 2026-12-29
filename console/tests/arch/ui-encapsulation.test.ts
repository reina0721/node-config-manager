import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { ESLint } from 'eslint'
import { beforeAll, describe, expect, it } from 'vitest'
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

describe('Arch Guard 03: UI deep-module encapsulation & single-engine primitives', () => {
  const uiPrivatePackages = readUiEncapsulatedPackages(consoleDir)
  const eslint = new ESLint({
    cwd: consoleDir,
    overrideConfigFile: path.join(consoleDir, 'internal/lint-config/eslint.config.mjs'),
  })

  beforeAll(async () => {
    await eslint.calculateConfigForFile('platform/shell/Controls.vue')
  }, 60_000)

  it('negative control: catches raw native controls and raw v-ripple in consumer layers', async () => {
    const [result] = await eslint.lintText(
      `<template><button>Save</button><select /><textarea /><DkButton>OK</DkButton></template>`,
      { filePath: 'platform/shell/Controls.vue' },
    )
    expect(result.messages.filter(m => m.ruleId === 'nodectl-arch/no-native-controls')).toHaveLength(3)

    const [rippleNeg] = await eslint.lintText(
      `<script setup lang="ts">\nimport { vRipple } from '~/ui'\n</script>\n<template><a v-ripple class="dk-action-surface" href="/x">Go</a></template>`,
      { filePath: 'platform/shell/RawLink.vue' },
    )
    expect(rippleNeg.messages.filter(m => m.ruleId === 'nodectl-arch/no-raw-ripple-in-consumers')).toHaveLength(3)
  })

  it('forbids direct imports of UI-encapsulated third-party libraries outside ui/', () => {
    const roots = ['app', 'server', 'sdk', 'platform', 'domains'].map(r => path.join(consoleDir, r))
    const violations: string[] = []
    for (const root of roots) {
      for (const f of walkFiles(root)) {
        for (const spec of extractModuleSpecifiers(fs.readFileSync(f, 'utf8'))) {
          if (matchesPackageImport(spec, uiPrivatePackages)) {
            violations.push(`${path.relative(consoleDir, f)} -> ${spec}`)
          }
        }
      }
    }
    expect(violations).toEqual([])
  })
})
