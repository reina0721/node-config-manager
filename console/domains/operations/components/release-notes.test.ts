import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import ReleaseNotesRenderer from './ReleaseNotesRenderer.vue'

describe('ReleaseNotesRenderer', () => {
  it('renders headings, bullet lists, inline code, and bold text cleanly without raw markdown markers', () => {
    const md = [
      '## Highlights',
      '- Added **Cosign OIDC** verification for `nodectl` binaries',
      '- Fixed `<script>alert(1)</script>` escaping',
      '',
      'Upgrade with **zero downtime**.',
    ].join('\n')

    const wrapper = mount(ReleaseNotesRenderer, { props: { source: md } })

    expect(wrapper.find('h4').text()).toBe('Highlights')
    expect(wrapper.findAll('li')).toHaveLength(2)
    expect(wrapper.find('strong').text()).toBe('Cosign OIDC')
    expect(wrapper.find('code').text()).toBe('nodectl')
    expect(wrapper.text()).not.toContain('##')
    expect(wrapper.text()).not.toContain('**')
    // XSS safety: script tags are rendered as literal text, never executable DOM elements
    expect(wrapper.find('script').exists()).toBe(false)
    expect(wrapper.text()).toContain('<script>alert(1)</script>')
  })
})
