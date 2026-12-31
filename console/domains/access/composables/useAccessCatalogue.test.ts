import { parseEntityQuickJump } from '~/sdk'
import { describe, expect, it } from 'vitest'
import { accessCommandContributions, accessNavContributions } from '../contributions/index.ts'
import { formatImpactToken } from './useAccessCatalogue.ts'

describe('Wave 2 Access catalogue helpers & entity quick jump', () => {
  const t = (key: string, params?: Record<string, string | number>) =>
    params ? `${key}:${JSON.stringify(params)}` : key

  it('maps machine impact tokens to localized badges with expected tones', () => {
    expect(formatImpactToken('symlink_flip', t)).toEqual({
      label: 'access.impact.symlinkFlip',
      tone: 'success',
    })
    expect(formatImpactToken('reload:nginx', t)).toEqual({
      label: 'access.impact.reloadUnit:{"unit":"nginx"}',
      tone: 'info',
    })
    expect(formatImpactToken('restart:xray', t)).toEqual({
      label: 'access.impact.restartUnit:{"unit":"xray"}',
      tone: 'warning',
    })
    expect(formatImpactToken('noop', t)).toEqual({
      label: 'access.impact.noop',
      tone: 'neutral',
    })
  })

  it('parses host: and inbound: entity quick-jump references', () => {
    expect(parseEntityQuickJump('host:ce4a091a-956d-4ee8-8d4d-b8db71019e92')).toEqual({
      kind: 'host',
      hostId: 'ce4a091a-956d-4ee8-8d4d-b8db71019e92',
    })
    expect(parseEntityQuickJump('inbound:xhttp')).toEqual({
      kind: 'inbound',
      inboundId: 'xhttp',
    })
  })

  it('exposes 4 flat 1-click proxy sidebar nav entries while preserving all 6 command routes', () => {
    expect(accessNavContributions.map(n => ({ to: n.to, group: n.group, order: n.order }))).toEqual([
      { to: '/access/inbounds', group: 'proxy', order: 10 },
      { to: '/access/clients', group: 'proxy', order: 20 },
      { to: '/access/groups', group: 'proxy', order: 30 },
      { to: '/access/hosts', group: 'proxy', order: 40 },
    ])
    expect(accessNavContributions[1]?.matchPaths).toEqual([
      '/access/clients',
      '/access/share',
      '/access/clients-export',
    ])
    expect(accessCommandContributions.map(c => c.to)).toEqual([
      '/access/inbounds',
      '/access/hosts',
      '/access/clients',
      '/access/groups',
      '/access/share',
      '/access/clients-export',
    ])
  })
})
