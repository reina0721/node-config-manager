import type { CommandContribution, NavContribution } from '~/sdk'

export const systemNavContributions: readonly NavContribution[] = [
  {
    id: 'system.xray',
    group: 'proxy',
    labelKey: 'system.nav.xray',
    icon: 'terminal',
    to: '/system/xray',
    order: 70,
  },
  {
    id: 'system.panel',
    group: 'infra',
    labelKey: 'system.nav.panel',
    icon: 'shield-check',
    to: '/system/panel',
    matchPaths: ['/system/panel', '/system/secrets', '/system/openapi'],
    order: 30,
  },
]

export const systemCommandContributions: readonly CommandContribution[] = [
  {
    id: 'system.cmd.panel',
    titleKey: 'system.nav.panel',
    icon: 'shield-check',
    to: '/system/panel',
    keywords: ['panel', 'security', 'session', 'totp', '2fa', 'password', 'audit'],
  },
  {
    id: 'system.cmd.secrets',
    titleKey: 'system.nav.secrets',
    icon: 'key',
    to: '/system/secrets',
    keywords: ['secrets', 'credentials', 'rotate', 'uuid', 'reality', 'token'],
  },
  {
    id: 'system.cmd.xray',
    titleKey: 'system.nav.xray',
    icon: 'terminal',
    to: '/system/xray',
    keywords: ['xray', 'snapshot', 'json', 'runtime', 'config'],
  },
  {
    id: 'system.cmd.openapi',
    titleKey: 'system.nav.openapi',
    icon: 'book-open',
    to: '/system/openapi',
    keywords: ['openapi', 'api', 'schema', 'contract'],
  },
]
