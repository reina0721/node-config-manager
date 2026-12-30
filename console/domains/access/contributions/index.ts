import type { CommandContribution, NavContribution } from '~/sdk'

export const accessNavContributions: readonly NavContribution[] = [
  {
    id: 'access.hosts',
    group: 'access',
    labelKey: 'access.nav.hosts',
    icon: 'globe',
    to: '/access/hosts',
    order: 20,
  },
  {
    id: 'access.inbounds',
    group: 'access',
    labelKey: 'access.nav.inbounds',
    icon: 'cable',
    to: '/access/inbounds',
    order: 21,
  },
  {
    id: 'access.groups',
    group: 'access',
    labelKey: 'access.nav.groups',
    icon: 'layers',
    to: '/access/groups',
    order: 22,
  },
  {
    id: 'access.clients',
    group: 'access',
    labelKey: 'access.nav.clients',
    icon: 'users',
    to: '/access/clients',
    order: 23,
  },
  {
    id: 'access.share',
    group: 'access',
    labelKey: 'access.nav.share',
    icon: 'share-2',
    to: '/access/share',
    order: 24,
  },
  {
    id: 'access.export',
    group: 'access',
    labelKey: 'access.nav.export',
    icon: 'download',
    to: '/access/clients-export',
    order: 25,
  },
]

export const accessCommandContributions: readonly CommandContribution[] = [
  {
    id: 'access.cmd.hosts',
    titleKey: 'access.nav.hosts',
    icon: 'globe',
    to: '/access/hosts',
    keywords: ['hosts', 'cdn', 'sni', 'alpn', 'utls', 'qr', 'vless', '3x-ui'],
  },
  {
    id: 'access.cmd.inbounds',
    titleKey: 'access.nav.inbounds',
    icon: 'cable',
    to: '/access/inbounds',
    keywords: ['inbounds', 'xhttp', 'ws', 'reality', 'tuic', 'mtproto', 'hysteria2'],
  },
  {
    id: 'access.cmd.groups',
    titleKey: 'access.nav.groups',
    icon: 'layers',
    to: '/access/groups',
    keywords: ['groups', 'bundle', 'access-group'],
  },
  {
    id: 'access.cmd.clients',
    titleKey: 'access.nav.clients',
    icon: 'users',
    to: '/access/clients',
    keywords: ['clients', 'enrollment', 'proxy-access', 'claim'],
  },
]
