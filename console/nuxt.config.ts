import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { addRouteMiddleware } from '@nuxt/kit'
import type { NuxtPage } from 'nuxt/schema'

const rootDir = path.dirname(fileURLToPath(import.meta.url))

const DOMAIN_NAMES = [
  'overview',
  'access',
  'traffic',
  'operations',
  'config',
  'system',
] as const

const PLATFORM_PAGE_OWNERS = ['auth', 'shell'] as const

const excludedDomains = new Set(
  (process.env.NODECTL_EXCLUDE_DOMAINS ?? '')
    .split(',')
    .map(s => s.trim())
    .filter(Boolean),
)

const enabledDomainNames = DOMAIN_NAMES.filter(d => !excludedDomains.has(d))

function walkVuePages(dir: string): string[] {
  if (!fs.existsSync(dir)) return []
  const out: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) out.push(...walkVuePages(full))
    else if (entry.name.endsWith('.vue')) out.push(full)
  }
  return out.sort()
}

function collectPagesFromDir(pagesDir: string): NuxtPage[] {
  const files = walkVuePages(pagesDir)
  const relNoExts = new Set(
    files.map(f => path.relative(pagesDir, f).replaceAll('\\', '/').replace(/\.vue$/, '')),
  )

  return files.map((file) => {
    const relNoExt = path.relative(pagesDir, file).replaceAll('\\', '/').replace(/\.vue$/, '')
    const segments = relNoExt.split('/')
    const parentPrefix = segments.length > 1 ? `${segments.slice(0, -1).join('/')}/` : ''
    const hasSiblingIndex = relNoExts.has(`${parentPrefix}index`)

    const nameSegments = segments.filter(
      (s, idx) => !(s === 'index' && idx === segments.length - 1 && segments.length > 1),
    )
    const name = nameSegments
      .map(s => s.replace(/^\[\.\.\.(.+)\]$/, '$1').replace(/^\[(.+)\]$/, '$1'))
      .join('-')

    const routeSegments = segments
      .filter((s, idx) => !(s === 'index' && idx === segments.length - 1))
      .map((s) => {
        const catchAll = /^\[\.\.\.(.+)\]$/.exec(s)
        if (catchAll) return `:${catchAll[1]}(.*)*`
        const dyn = /^\[(.+)\]$/.exec(s)
        if (dyn) return hasSiblingIndex ? `:${dyn[1]}` : `:${dyn[1]}()`
        return s
      })

    return {
      name,
      path: `/${routeSegments.join('/')}`,
      file: file.replaceAll('\\', '/'),
    }
  })
}

const devHost = process.env.NODECTL_CONSOLE_HOST || '127.0.0.1'
const devPort = Number.parseInt(process.env.NODECTL_CONSOLE_PORT || '3100', 10) || 3100
const consolePkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8')) as { version?: string }
const consoleVersion = `v${consolePkg.version || '0.0.0'}`

export default defineNuxtConfig({
  compatibilityDate: '2026-04-01',
  ssr: false,
  pages: true,
  telemetry: false,
  devtools: { enabled: false },
  components: [],
  imports: {
    scan: false,
  },
  devServer: {
    host: devHost,
    port: devPort,
  },
  build: {
    transpile: ['vue-directive-ripple'],
  },
  nitro: {
    preset: 'static',
    prerender: {
      crawlLinks: false,
      routes: ['/'],
      failOnError: false,
    },
  },
  modules: [
    '@pinia/nuxt',
    (_options, nuxt) => {
      const specificAliases: Record<string, string> = {
        '~/ui/boot-script': path.join(rootDir, 'ui', 'tokens', 'boot-script.ts'),
        '~/ui': path.join(rootDir, 'ui'),
        '~/sdk': path.join(rootDir, 'sdk'),
        '~/platform': path.join(rootDir, 'platform'),
        '~/domains': path.join(rootDir, 'domains'),
      }
      const existingAliases = { ...nuxt.options.alias }
      for (const k of Object.keys(specificAliases)) {
        delete existingAliases[k]
      }
      nuxt.options.alias = {
        ...specificAliases,
        ...existingAliases,
      }

      const defaultLayoutPath = path.join(rootDir, 'platform', 'shell', 'layouts', 'default.vue')
      if (fs.existsSync(defaultLayoutPath)) {
        nuxt.hook('app:templates', (app) => {
          app.layouts.default = {
            name: 'default',
            file: defaultLayoutPath,
          }
        })
      }
      const authMiddlewarePath = path.join(rootDir, 'platform', 'auth', 'middleware', 'auth.global.ts')
      if (fs.existsSync(authMiddlewarePath)) {
        addRouteMiddleware({ name: 'auth', path: authMiddlewarePath, global: true })
      }

      nuxt.hook('vite:extendConfig', (viteConfig, { isClient }) => {
        if (!isClient) return
        const cfgAny = viteConfig as Record<string, any>
        cfgAny.build = cfgAny.build || {}
        const buildAny = cfgAny.build as Record<string, any>
        buildAny.rolldownOptions = buildAny.rolldownOptions || {}
        buildAny.rolldownOptions.output = buildAny.rolldownOptions.output || {}

        const prevGroups = Array.isArray(buildAny.rolldownOptions.output.codeSplitting?.groups)
          ? buildAny.rolldownOptions.output.codeSplitting.groups
          : []

        const domainGroups = enabledDomainNames.map(domainName => ({
          name: `domain-${domainName}`,
          test: new RegExp(
            `[\\\\/]domains[\\\\/]${domainName}[\\\\/](?!extension\\.manifest\\.[jt]s(?:\\?|$)|contributions[\\\\/]|locales[\\\\/])`,
          ),
          priority: 20,
          includeDependenciesRecursively: false,
        }))

        buildAny.rolldownOptions.output.chunkFileNames = '_nuxt/[name]-[hash].js'
        buildAny.rolldownOptions.output.codeSplitting = {
          ...buildAny.rolldownOptions.output.codeSplitting,
          groups: [
            ...prevGroups,
            {
              name: 'vendor-vue',
              test: /[\\/]node_modules[\\/](?:vue|@vue|vue-router|pinia)[\\/]/,
              priority: 45,
            },
            {
              name: 'vendor-query',
              test: /[\\/]node_modules[\\/]@tanstack[\\/](?:vue-query|query-core)[\\/]/,
              priority: 40,
            },
            {
              name: 'vendor-ui',
              test: /[\\/]node_modules[\\/](?:reka-ui|@floating-ui|@tanstack[\\/]vue-table|@tanstack[\\/]vue-virtual|lucide-vue-next|dompurify|@internationalized)[\\/]/,
              priority: 35,
            },
            ...domainGroups,
          ],
        }
      })
    },
  ],
  hooks: {
    'pages:extend'(pages) {
      const seenPaths = new Set(pages.map(p => p.path))
      const pageRoots = [
        ...PLATFORM_PAGE_OWNERS.map(p => path.join(rootDir, 'platform', p, 'pages')),
        ...enabledDomainNames.map(d => path.join(rootDir, 'domains', d, 'pages')),
      ]
      for (const pagesDir of pageRoots) {
        for (const page of collectPagesFromDir(pagesDir)) {
          if (!seenPaths.has(page.path)) {
            seenPaths.add(page.path)
            pages.push(page)
          }
        }
      }
    },
  },
  css: [path.join(rootDir, 'ui', 'styles.css')],
  app: {
    baseURL: '/nc/',
    head: {
      title: 'nodectl Console',
      meta: [
        { name: 'viewport', content: 'width=device-width, initial-scale=1' },
        { name: 'robots', content: 'noindex, nofollow' },
      ],
    },
  },
  runtimeConfig: {
    backendOrigin: process.env.NODECTL_BACKEND_ORIGIN || 'http://127.0.0.1:9080',
    public: {
      appName: 'nodectl Console',
      consoleVersion,
      apiBase: '/nc/api',
      defaultLocale: process.env.NODECTL_DEFAULT_LOCALE || 'zh-Hans',
      environment: process.env.NODE_ENV === 'production' ? 'production' : 'development',
      excludedDomains: [...excludedDomains],
    },
  },
  typescript: {
    strict: true,
    typeCheck: false,
    tsConfig: {
      include: [
        '../ui/**/*',
        '../sdk/**/*',
        '../platform/**/*',
        '../domains/**/*',
      ],
    },
  },
})
