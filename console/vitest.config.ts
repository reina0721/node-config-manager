import { fileURLToPath } from 'node:url'
import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vitest/config'

const rootDir = fileURLToPath(new URL('.', import.meta.url))

export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: [
      { find: /^~\/ui\/boot-script$/, replacement: `${rootDir}ui/tokens/boot-script.ts` },
      { find: /^~\/ui$/, replacement: `${rootDir}ui/index.ts` },
      { find: /^~\/ui\/(.*)$/, replacement: `${rootDir}ui/$1` },
      { find: /^~\/sdk$/, replacement: `${rootDir}sdk/index.ts` },
      { find: /^~\/sdk\/(.*)$/, replacement: `${rootDir}sdk/$1` },
      { find: /^~\/platform\/auth$/, replacement: `${rootDir}platform/auth/index.ts` },
      { find: /^~\/platform\/data$/, replacement: `${rootDir}platform/data/index.ts` },
      { find: /^~\/platform\/i18n\/enums$/, replacement: `${rootDir}platform/i18n/enums.ts` },
      { find: /^~\/platform\/i18n$/, replacement: `${rootDir}platform/i18n/index.ts` },
      { find: /^~\/platform\/shell$/, replacement: `${rootDir}platform/shell/index.ts` },
      { find: /^~\/platform\/(.*)$/, replacement: `${rootDir}platform/$1` },
      { find: /^~\/domains\/(.*)$/, replacement: `${rootDir}domains/$1` },
      {
        find: /^vue-directive-ripple$/,
        replacement: `${rootDir}node_modules/vue-directive-ripple/dist/index.client.js`,
      },
    ],
  },
  test: {
    testTimeout: 15_000,
    server: { deps: { inline: ['vue-directive-ripple'] } },
    environment: 'happy-dom',
    globals: false,
    include: [
      'ui/**/*.test.ts',
      'sdk/**/*.test.ts',
      'platform/**/*.test.ts',
      'domains/**/*.test.ts',
      'server/**/*.test.ts',
      'tests/arch/**/*.test.ts',
    ],
    exclude: ['**/node_modules/**', '**/.nuxt/**', '**/.output/**', 'tests/e2e/**'],
  },
})
