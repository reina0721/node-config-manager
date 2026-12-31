import type { CommandContribution, NavContribution } from '~/sdk'

export const accessNavContributions: readonly NavContribution[] = [
  {
    id: 'access.inbounds',
    group: 'proxy',
    labelKey: 'access.nav.inbounds',
    icon: 'cable',
    to: '/access/inbounds',
    order: 10,
  },
  {
    id: 'access.clients',
    group: 'proxy',
    labelKey: 'access.nav.clients',
    icon: 'users',
    to: '/access/clients',
    matchPaths: ['/access/clients', '/access/share', '/access/clients-export'],
    order: 20,
  },
  {
    id: 'access.groups',
    group: 'proxy',
    labelKey: 'access.nav.groups',
    icon: 'layers',
    to: '/access/groups',
    order: 30,
  },
  {
    id: 'access.hosts',
    group: 'proxy',
    labelKey: 'access.nav.hosts',
    icon: 'globe',
    to: '/access/hosts',
    order: 40,
  },
]

export const accessCommandContributions: readonly CommandContribution[] = [
  {
    id: 'access.cmd.inbounds',
    titleKey: 'access.nav.inbounds',
    icon: 'cable',
    to: '/access/inbounds',
    keywords: ['inbounds', 'xhttp', 'ws', 'reality', 'tuic', 'mtproto', 'hysteria2'],
  },
  {
    id: 'access.cmd.hosts',
    titleKey: 'access.nav.hosts',
    icon: 'globe',
    to: '/access/hosts',
    keywords: ['hosts', 'cdn', 'sni', 'alpn', 'utls', 'qr', 'vless', '3x-ui'],
  },
  {
    id: 'access.cmd.clients',
    titleKey: 'access.nav.clients',
    icon: 'users',
    to: '/access/clients',
    keywords: ['clients', 'enrollment', 'proxy-access', 'claim', 'quota'],
  },
  {
    id: 'access.cmd.groups',
    titleKey: 'access.nav.groups',
    icon: 'layers',
    to: '/access/groups',
    keywords: ['groups', 'bundle', 'access-group'],
  },
  {
    id: 'access.cmd.share',
    titleKey: 'access.nav.share',
    icon: 'share-2',
    to: '/access/share',
    keywords: ['share', 'nodes', 'subscription', 'token'],
  },
  {
    id: 'access.cmd.export',
    titleKey: 'access.nav.export',
    icon: 'download',
    to: '/access/clients-export',
    keywords: ['export', 'clash', 'mihomo', 'xray', 'profile'],
  },
]
