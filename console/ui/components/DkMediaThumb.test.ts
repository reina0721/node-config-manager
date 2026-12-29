import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import { defineComponent, h } from 'vue'
import DkLocaleProvider from './DkLocaleProvider.vue'
import DkMediaThumb from './DkMediaThumb.vue'

describe('DkMediaThumb and DkLocaleProvider data-saver context', () => {
  it('suppresses image loading when dataSaver is enabled on the provider and allows explicit override', () => {
    const Host = defineComponent({
      props: { dataSaver: { type: Boolean, default: false } },
      setup(props) {
        return () =>
          h(DkLocaleProvider, { locale: 'zh-Hans', dataSaver: props.dataSaver }, {
            default: () => [
              h(DkMediaThumb, { src: 'https://cdn.example/cover.jpg', alt: 'inherited' }),
              h(DkMediaThumb, { src: 'https://cdn.example/cover.jpg', alt: 'override', dataSaver: false }),
            ],
          })
      },
    })

    const wrapper = mount(Host, { props: { dataSaver: true } })
    const thumbs = wrapper.findAll('.dk-thumb')
    expect(thumbs[0]!.find('img').exists()).toBe(false)
    expect(thumbs[1]!.find('img').exists()).toBe(true)
  })
})
