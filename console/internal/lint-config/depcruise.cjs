const fs = require('node:fs')
const path = require('node:path')

const consolePkg = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../package.json'), 'utf8'),
)
const uiEncapsulatedDeps = (consolePkg.uiEncapsulatedDependencies || [])
  .map(name => name.replaceAll(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  .join('|')

/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: 'no-circular',
      severity: 'error',
      comment: 'Circular dependencies are forbidden across console layers.',
      from: {},
      to: { circular: true },
    },
    {
      name: 'ui-pure-foundation',
      severity: 'error',
      comment: 'ui/ must remain transport-agnostic and never depend on sdk/, platform/, domains/, app/, or server/.',
      from: { path: '^ui/' },
      to: { path: '^(?:sdk/|platform/|domains/|app/|server/)' },
    },
    {
      name: 'sdk-transport-zero-ui',
      severity: 'error',
      comment: 'Pure SDK HTTP/transport and error modules must have zero imports from ui/.',
      from: { path: '^sdk/(?:http|client|errors)\\.ts$' },
      to: { path: '^ui/' },
    },
    {
      name: 'sdk-pure-contract',
      severity: 'error',
      comment: 'sdk/ may depend downward only on pure TS ui/tokens/types.ts for theme/locale token types and must never depend on Vue components, platform/, domains/, app/, server/, Vue, Nuxt, Pinia, or TanStack.',
      from: { path: '^sdk/' },
      to: {
        path: `^(?:ui/(?!tokens/types\\.ts$)|platform/|domains/|app/|server/|(?:^|(?:^|/)node_modules/)(?:vue|vue-router|nuxt|@nuxt|pinia|@tanstack|${uiEncapsulatedDeps})(?:/|$))`,
      },
    },
    {
      name: 'platform-no-domain-or-app-import',
      severity: 'error',
      comment: 'platform/* must never reverse-depend on domains/*, app/, or server/.',
      from: { path: '^platform/' },
      to: { path: '^(?:domains/|app/|server/)' },
    },
    {
      name: 'domains-strict-isolation',
      severity: 'error',
      comment: 'domains/<A> must never directly import sibling domains/<B>; use ~/sdk contracts or platform/shell extension slots.',
      from: { path: '^domains/([^/]+)/' },
      to: {
        path: '^domains/(?!$1/)[^/]+/',
      },
    },
    {
      name: 'domains-no-app-or-server-import',
      severity: 'error',
      comment: 'domains/* must never import upward from app/ or server/.',
      from: { path: '^domains/' },
      to: { path: '^(?:app/|server/)' },
    },
    {
      name: 'no-direct-ui-primitives-outside-ui',
      severity: 'error',
      comment: 'Only ui/ may import third-party UI dependencies encapsulated inside ~/ui.',
      from: { pathNot: '^ui/' },
      to: {
        path: `(?:^|(?:^|/)node_modules/)(?:${uiEncapsulatedDeps})(?:/|$)`,
      },
    },
    {
      name: 'vue-directive-ripple-isolated-to-motion-ripple',
      severity: 'error',
      comment: 'Inside ui/, only ui/motion-ripple/ may import vue-directive-ripple.',
      from: { path: '^ui/', pathNot: '^ui/motion-ripple/' },
      to: {
        path: '(?:^|(?:^|/)node_modules/)vue-directive-ripple(?:/|$)',
      },
    },
    {
      name: 'no-material-web-all-barrel',
      severity: 'error',
      comment: 'Never import @material/web/all.js.',
      from: {},
      to: { path: '@material/web/all' },
    },
  ],
  options: {
    doNotFollow: {
      path: ['node_modules', '\\.nuxt', '\\.output', 'dist'],
    },
    exclude: {
      path: ['\\.nuxt', '\\.output', 'dist', 'generated/openapi\\.d\\.ts'],
    },
    tsPreCompilationDeps: true,
    enhancedResolveOptions: {
      extensions: ['.ts', '.mts', '.js', '.mjs', '.vue', '.json'],
    },
  },
}
