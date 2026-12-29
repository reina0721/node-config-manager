import type { CommandContribution, NavContribution } from '~/sdk'

export const accessNavContributions: readonly NavContribution[] = [
  {
    id: 'access.inbounds',
    group: 'access',
    labelKey: 'access.nav.inbounds',
    icon: 'cable',
    to: '/access/inbounds',
    order: 20,
  },
  {
    id: 'access.clients',
    group: 'access',
    labelKey: 'access.nav.clients',
    icon: 'users',
    to: '/access/clients',
    order: 21,
  },
  {
    id: 'access.share',
    group: 'access',
    labelKey: 'access.nav.share',
    icon: 'share-2',
    to: '/access/share',
    order: 22,
  },
  {
    id: 'access.export',
    group: 'access',
    labelKey: 'access.nav.export',
    icon: 'download',
    to: '/access/clients-export',
    order: 23,
  },
]

export const accessCommandContributions: readonly CommandContribution[] = [
  {
    id: 'access.cmd.inbounds',
    titleKey: 'access.nav.inbounds',
    icon: 'cable',
    to: '/access/inbounds',
    keywords: ['inbounds', 'xhttp', 'ws', 'reality', 'tuic', 'mtproto'],
  },
  {
    id: 'access.cmd.clients',
    titleKey: 'access.nav.clients',
    icon: 'users',
    to: '/access/clients',
    keywords: ['clients', 'enrollment', 'proxy-access', 'claim'],
  },
]
