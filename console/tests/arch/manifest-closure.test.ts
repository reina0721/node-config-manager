import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { ExtensionManifest } from '~/sdk'
import { bootDomainRegistry, getDiagnostics, resetDomainRegistryForTest } from '~/platform/shell'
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

describe('Arch Guard 06: Static domain manifest closure & i18n key verification', () => {
  it('boots all 6 domain manifests cleanly with live diagnostics and valid nav/command i18n keys', async () => {
    const domainsRoot = path.join(consoleDir, 'domains')
    const domainDirs = fs.readdirSync(domainsRoot, { withFileTypes: true })
      .filter(d => d.isDirectory())
      .map(d => d.name)
      .toSorted()

    expect(domainDirs).toEqual(['access', 'config', 'operations', 'overview', 'system', 'traffic'])

    const manifests: ExtensionManifest[] = []
    const violations: string[] = []
    for (const domain of domainDirs) {
      const manifestPath = path.join(domainsRoot, domain, 'extension.manifest.ts')
      const mod = (await import(pathToFileURL(manifestPath).href)) as { default?: ExtensionManifest }
      if (!mod.default) {
        violations.push(`${domain}: missing default manifest export`)
        continue
      }
      manifests.push(mod.default)
      const enKeys = flattenKeys(
        JSON.parse(fs.readFileSync(path.join(domainsRoot, domain, 'locales', 'en.json'), 'utf8')) as Record<string, unknown>,
      )
      for (const nav of (await mod.default.contributions?.nav?.()) ?? []) {
        if (!enKeys[nav.labelKey]) violations.push(`${domain}: missing nav i18n key ${nav.labelKey}`)
      }
      for (const cmd of (await mod.default.contributions?.commands?.()) ?? []) {
        if (!enKeys[cmd.titleKey]) violations.push(`${domain}: missing command i18n key ${cmd.titleKey}`)
      }
    }

    resetDomainRegistryForTest()
    await bootDomainRegistry(manifests)
    const snap = getDiagnostics()
    expect(snap.state).toBe('ready')
    expect(snap.extensions).toHaveLength(6)
    expect(violations).toEqual([])
    resetDomainRegistryForTest()
  })
})
