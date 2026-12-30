import type { CommandContribution, NavContribution } from '~/sdk'

export const trafficNavContributions: readonly NavContribution[] = [
  {
    id: 'traffic.nodes',
    group: 'traffic',
    labelKey: 'traffic.nav.nodes',
    icon: 'globe',
    to: '/traffic/nodes',
    order: 30,
  },
  {
    id: 'traffic.routing',
    group: 'traffic',
    labelKey: 'traffic.nav.routing',
    icon: 'git-branch',
    to: '/traffic/routing',
    order: 31,
  },
  {
    id: 'traffic.egress',
    group: 'traffic',
    labelKey: 'traffic.nav.egress',
    icon: 'shield',
    to: '/traffic/egress',
    order: 32,
  },
  {
    id: 'traffic.dns',
    group: 'traffic',
    labelKey: 'traffic.nav.dns',
    icon: 'radar',
    to: '/traffic/dns',
    order: 33,
  },
]

export const trafficCommandContributions: readonly CommandContribution[] = [
  {
    id: 'traffic.cmd.routing',
    titleKey: 'traffic.nav.routing',
    icon: 'git-branch',
    to: '/traffic/routing',
    keywords: ['routing', 'match', 'outbound', 'rules', 'warp', 'cn-warp'],
  },
  {
    id: 'traffic.cmd.egress',
    titleKey: 'traffic.nav.egress',
    icon: 'shield',
    to: '/traffic/egress',
    keywords: ['egress', 'upstream', 'outbound', 'socks5', 'vless', 'round-robin', 'warp'],
  },
]
