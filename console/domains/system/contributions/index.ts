import type { CommandContribution, NavContribution } from '~/sdk'

export const systemNavContributions: readonly NavContribution[] = [
  {
    id: 'system.panel',
    group: 'system',
    labelKey: 'system.nav.panel',
    icon: 'shield-check',
    to: '/system/panel',
    order: 60,
  },
  {
    id: 'system.secrets',
    group: 'system',
    labelKey: 'system.nav.secrets',
    icon: 'key',
    to: '/system/secrets',
    order: 61,
  },
  {
    id: 'system.xray',
    group: 'system',
    labelKey: 'system.nav.xray',
    icon: 'terminal',
    to: '/system/xray',
    order: 62,
  },
  {
    id: 'system.openapi',
    group: 'system',
    labelKey: 'system.nav.openapi',
    icon: 'book-open',
    to: '/system/openapi',
    order: 63,
  },
]

export const systemCommandContributions: readonly CommandContribution[] = [
  {
    id: 'system.cmd.panel',
    titleKey: 'system.nav.panel',
    icon: 'shield-check',
    to: '/system/panel',
    keywords: ['panel', 'security', 'session', 'token', 'audit'],
  },
  {
    id: 'system.cmd.secrets',
    titleKey: 'system.nav.secrets',
    icon: 'key',
    to: '/system/secrets',
    keywords: ['secrets', 'credentials', 'rotate', 'uuid', 'reality', 'token'],
  },
  {
    id: 'system.cmd.openapi',
    titleKey: 'system.nav.openapi',
    icon: 'book-open',
    to: '/system/openapi',
    keywords: ['openapi', 'api', 'schema', 'contract'],
  },
]
