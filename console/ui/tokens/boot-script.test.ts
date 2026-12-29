import { describe, expect, it } from 'vitest'
import {
  PREFERENCE_STORAGE_KEY,
  getThemeHydrationInlineScript,
  injectBootScriptIntoHead,
} from './boot-script.ts'

describe('boot-script pre-hydration injection', () => {
  it('places the inline script immediately after <meta charset> and before stylesheets', () => {
    const head = [
      '<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="/_nuxt/entry.css">',
    ]
    const script = getThemeHydrationInlineScript()

    injectBootScriptIntoHead(head, script)

    const rendered = head.join('')
    const charsetIdx = rendered.indexOf('<meta charset="utf-8">')
    const scriptIdx = rendered.indexOf(`<script>${script}</script>`)
    const cssIdx = rendered.indexOf('<link rel="stylesheet"')

    expect(charsetIdx).toBe(0)
    expect(scriptIdx).toBe('<meta charset="utf-8">'.length)
    expect(scriptIdx).toBeLessThan(cssIdx)
    expect(script).toContain(PREFERENCE_STORAGE_KEY)
    expect(script).toContain("root.dataset.booting = 'true'")
    expect(script).toContain('root.dataset.loadingStyle')
    expect(script).toContain('root.dataset.skeletonAnim')
    expect(script).toContain('root.dataset.density')
  })

  it('handles case-insensitive charset declarations and falls back to unshift when absent', () => {
    const withUpper = ['<META CHARSET="UTF-8"><title>Console</title>']
    injectBootScriptIntoHead(withUpper, 'window.__ok=1')
    expect(withUpper[0]).toBe('<META CHARSET="UTF-8"><script>window.__ok=1</script><title>Console</title>')

    const withoutCharset = ['<title>Console</title>']
    injectBootScriptIntoHead(withoutCharset, 'window.__ok=2')
    expect(withoutCharset).toEqual(['<script>window.__ok=2</script>', '<title>Console</title>'])
  })
})
