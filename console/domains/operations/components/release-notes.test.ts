import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import ReleaseNotesRenderer from './ReleaseNotesRenderer.vue'

describe('ReleaseNotesRenderer', () => {
  it('renders headings, bullet lists, inline code, nested bold+code, and links without raw markdown markers', () => {
    const md = [
      '## Highlights',
      '- Added **Cosign OIDC** verification for `nodectl` binaries',
      '- Upgraded **`Catalogue`** schema and [release docs](https://example.com/release)',
      '- Fixed `<script>alert(1)</script>` and [bad](javascript:alert(1)) escaping',
      '',
      '```sh',
      'sudo nodectl doctor',
      '```',
      '',
      'Upgrade with **zero downtime**.',
    ].join('\n')

    const wrapper = mount(ReleaseNotesRenderer, { props: { source: md } })

    expect(wrapper.find('h4').text()).toBe('Highlights')
    expect(wrapper.findAll('li')).toHaveLength(3)
    const codes = wrapper.findAll('code').map(c => c.text())
    expect(codes).toContain('nodectl')
    expect(codes).toContain('Catalogue')
    expect(codes).toContain('sudo nodectl doctor')
    expect(wrapper.text()).not.toContain('##')
    expect(wrapper.text()).not.toContain('**')
    expect(wrapper.text()).not.toContain('`')
    // Safe HTTPS link rendered, unsafe javascript: link neutralized
    const links = wrapper.findAll('a')
    expect(links).toHaveLength(1)
    expect(links[0]!.attributes('href')).toBe('https://example.com/release')
    // XSS safety: script tags are rendered as literal text, never executable DOM elements
    expect(wrapper.find('script').exists()).toBe(false)
    expect(wrapper.text()).toContain('<script>alert(1)</script>')
  })
})
