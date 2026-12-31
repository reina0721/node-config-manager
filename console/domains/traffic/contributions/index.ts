import type { CommandContribution, NavContribution } from '~/sdk'

export const trafficNavContributions: readonly NavContribution[] = [
  {
    id: 'traffic.egress',
    group: 'proxy',
    labelKey: 'traffic.nav.egress',
    icon: 'waypoints',
    to: '/traffic/egress',
    order: 50,
  },
  {
    id: 'traffic.routing',
    group: 'proxy',
    labelKey: 'traffic.nav.routing',
    icon: 'git-branch',
    to: '/traffic/routing',
    order: 60,
  },
  {
    id: 'traffic.dns',
    group: 'infra',
    labelKey: 'traffic.nav.sitesTls',
    icon: 'globe',
    to: '/traffic/dns',
    order: 20,
    matchPaths: ['/traffic/dns', '/config/node', '/config/presets'],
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
  {
    id: 'traffic.cmd.dns',
    titleKey: 'traffic.nav.dns',
    icon: 'radar',
    to: '/traffic/dns',
    keywords: ['dns', 'tls', 'cloudflare', 'acme', 'certificate', 'domain'],
  },
]
