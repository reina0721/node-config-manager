import type { CommandContribution, NavContribution } from '~/sdk'

export const configNavContributions: readonly NavContribution[] = [
  {
    id: 'config.webSites',
    group: 'infra',
    labelKey: 'config.nav.webSites',
    icon: 'globe',
    to: '/web/sites',
    order: 20,
    matchPaths: ['/web/sites', '/traffic/dns', '/config/node', '/config/presets'],
  },
]

export const configCommandContributions: readonly CommandContribution[] = [
  {
    id: 'config.cmd.webSites',
    titleKey: 'config.nav.webSites',
    icon: 'globe',
    to: '/web/sites',
    keywords: ['nginx', 'sites', 'virtual host', 'edge', 'tls', 'acme', '443', 'routes'],
  },
  {
    id: 'config.cmd.nginxPreview',
    titleKey: 'config.nav.nginxPreview',
    icon: 'file-code',
    to: '/web/sites?tab=preview',
    keywords: ['nginx.conf', 'nginx -t', 'preview', 'test'],
  },
  {
    id: 'config.cmd.node',
    titleKey: 'config.nav.node',
    icon: 'file-code',
    to: '/config/node',
    keywords: ['config', 'node.toml', 'preview', 'apply', 'diff'],
    requiresStepUp: true,
  },
  {
    id: 'config.cmd.presets',
    titleKey: 'config.nav.presets',
    icon: 'sparkles',
    to: '/config/presets',
    keywords: ['presets', 'dmit', 'generic', 'safety', 'policy'],
  },
]
