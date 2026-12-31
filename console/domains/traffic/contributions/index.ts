import type { CommandContribution, NavContribution } from '~/sdk'

export const trafficNavContributions: readonly NavContribution[] = [
  {
    id: 'traffic.routing',
    group: 'traffic',
    labelKey: 'traffic.nav.workspace',
    icon: 'git-branch',
    to: '/traffic/routing',
    order: 30,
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
