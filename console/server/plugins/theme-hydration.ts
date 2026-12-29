import {
  getThemeHydrationInlineScript,
  injectBootScriptIntoHead,
} from '~/ui/boot-script'

export default defineNitroPlugin((nitroApp) => {
  nitroApp.hooks.hook('render:html', (html) => {
    injectBootScriptIntoHead(html.head, getThemeHydrationInlineScript())
  })
})
