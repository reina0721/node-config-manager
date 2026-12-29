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
    id: 'system.xray',
    group: 'system',
    labelKey: 'system.nav.xray',
    icon: 'terminal',
    to: '/system/xray',
    order: 61,
  },
  {
    id: 'system.openapi',
    group: 'system',
    labelKey: 'system.nav.openapi',
    icon: 'book-open',
    to: '/system/openapi',
    order: 62,
  },
]

export const systemCommandContributions: readonly CommandContribution[] = [
  {
    id: 'system.cmd.panel',
    titleKey: 'system.nav.panel',
    icon: 'shield-check',
    to: '/system/panel',
    keywords: ['panel', 'security', 'session', 'token', 'credentials'],
  },
  {
    id: 'system.cmd.openapi',
    titleKey: 'system.nav.openapi',
    icon: 'book-open',
    to: '/system/openapi',
    keywords: ['openapi', 'api', 'schema', 'contract'],
  },
]
