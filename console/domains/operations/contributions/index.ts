import type { CommandContribution, NavContribution } from '~/sdk'

export const operationsNavContributions: readonly NavContribution[] = [
  {
    id: 'operations.services',
    group: 'operations',
    labelKey: 'operations.nav.services',
    icon: 'cpu',
    to: '/operations/services',
    order: 40,
  },
  {
    id: 'operations.jobs',
    group: 'operations',
    labelKey: 'operations.nav.jobs',
    icon: 'activity',
    to: '/operations/jobs',
    order: 41,
  },
  {
    id: 'operations.fleet',
    group: 'operations',
    labelKey: 'operations.nav.fleet',
    icon: 'network',
    to: '/operations/fleet',
    order: 42,
  },
  {
    id: 'operations.versions',
    group: 'operations',
    labelKey: 'operations.nav.versions',
    icon: 'git-commit-horizontal',
    to: '/operations/versions',
    order: 43,
  },
  {
    id: 'operations.backups',
    group: 'operations',
    labelKey: 'operations.nav.backups',
    icon: 'archive',
    to: '/operations/backups',
    order: 44,
  },
  {
    id: 'operations.diagnostics',
    group: 'operations',
    labelKey: 'operations.nav.diagnostics',
    icon: 'terminal',
    to: '/operations/diagnostics',
    order: 45,
  },
]

export const operationsCommandContributions: readonly CommandContribution[] = [
  {
    id: 'operations.cmd.fleet',
    titleKey: 'operations.nav.fleet',
    icon: 'network',
    to: '/operations/fleet',
    keywords: ['fleet', 'peers', 'multi-node', 'copy'],
  },
  {
    id: 'operations.cmd.services',
    titleKey: 'operations.nav.services',
    icon: 'cpu',
    to: '/operations/services',
    keywords: ['systemd', 'nginx', 'xray', 'usque', 'restart'],
  },
  {
    id: 'operations.cmd.diagnostics',
    titleKey: 'operations.nav.diagnostics',
    icon: 'terminal',
    to: '/operations/diagnostics',
    keywords: ['diagnostics', 'logs', 'smoke', 'sockets', 'routes', 'journal'],
  },
]
