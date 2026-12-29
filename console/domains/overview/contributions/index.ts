import type { CommandContribution, NavContribution } from '~/sdk'

export const overviewNavContributions: readonly NavContribution[] = [
  {
    id: 'overview.home',
    group: 'workspace',
    labelKey: 'overview.nav.title',
    icon: 'layout-dashboard',
    to: '/',
    order: 10,
  },
]

export const overviewCommandContributions: readonly CommandContribution[] = [
  {
    id: 'overview.cmd.home',
    titleKey: 'overview.nav.title',
    subtitleKey: 'overview.nav.subtitle',
    icon: 'layout-dashboard',
    to: '/',
    keywords: ['overview', 'dashboard', 'telemetry', 'health'],
  },
]
