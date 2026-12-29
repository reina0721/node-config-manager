import type { CommandContribution, NavContribution } from '~/sdk'

export const configNavContributions: readonly NavContribution[] = [
  {
    id: 'config.node',
    group: 'config',
    labelKey: 'config.nav.node',
    icon: 'file-code',
    to: '/config/node',
    order: 50,
  },
  {
    id: 'config.presets',
    group: 'config',
    labelKey: 'config.nav.presets',
    icon: 'sparkles',
    to: '/config/presets',
    order: 51,
  },
]

export const configCommandContributions: readonly CommandContribution[] = [
  {
    id: 'config.cmd.node',
    titleKey: 'config.nav.node',
    icon: 'file-code',
    to: '/config/node',
    keywords: ['config', 'node.toml', 'preview', 'apply', 'diff'],
    requiresStepUp: true,
  },
  {
    id: 'config.cmd.presets',
    titleKey: 'config.nav.presets',
    icon: 'sparkles',
    to: '/config/presets',
    keywords: ['presets', 'dmit', 'generic', 'safety', 'policy'],
  },
]
