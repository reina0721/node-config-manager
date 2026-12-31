import type { CommandContribution, NavContribution } from '~/sdk'

export const operationsNavContributions: readonly NavContribution[] = [
  {
    id: 'operations.fleet',
    group: 'infra',
    labelKey: 'operations.nav.nodes',
    icon: 'network',
    to: '/operations/fleet',
    order: 10,
  },
  {
    id: 'operations.services',
    group: 'infra',
    labelKey: 'operations.nav.ops',
    icon: 'activity',
    to: '/operations/services',
    order: 40,
    matchPaths: [
      '/operations/services',
      '/operations/backups',
      '/operations/diagnostics',
      '/operations/versions',
      '/operations/jobs',
    ],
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
    id: 'operations.cmd.versions',
    titleKey: 'operations.nav.versions',
    icon: 'git-commit-horizontal',
    to: '/operations/versions',
    keywords: ['versions', 'upgrade', 'update', 'release', 'cosign'],
  },
  {
    id: 'operations.cmd.backups',
    titleKey: 'operations.nav.backups',
    icon: 'archive',
    to: '/operations/backups',
    keywords: ['backups', 'snapshot', 'restore', 'rollback', 'recovery'],
  },
  {
    id: 'operations.cmd.diagnostics',
    titleKey: 'operations.nav.diagnostics',
    icon: 'terminal',
    to: '/operations/diagnostics',
    keywords: ['diagnostics', 'logs', 'smoke', 'sockets', 'routes', 'journal', 'rescue'],
  },
  {
    id: 'operations.cmd.jobs',
    titleKey: 'operations.nav.jobs',
    icon: 'activity',
    to: '/operations/jobs',
    keywords: ['jobs', 'tasks', 'async', 'progress'],
  },
]
