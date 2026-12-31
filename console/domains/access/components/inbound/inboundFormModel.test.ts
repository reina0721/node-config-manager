import { describe, expect, it } from 'vitest'
import type { Inbound } from '../../api/accessApi.ts'
import {
  buildProtocolSettings,
  buildSecuritySettings,
  buildTransportSettings,
  createDefaultProtocolDraft,
  createDefaultSecurityDraft,
  createDefaultTransportDraft,
  hasAwgObfs,
  hasCustomTlsCert,
  hasRawHttpHeader,
  hasRealityLimits,
  hasSockoptValues,
  hasVlessTestseed,
  hasXmuxSettings,
  hydrateProtocolDraft,
  hydrateSecurityDraft,
  hydrateTransportDraft,
  nextDraftRowKey,
} from './inboundFormModel.ts'

function baseInbound(overrides: Partial<Inbound> = {}): Inbound {
  return {
    remark: 'test-in',
    protocol: 'vless',
    transport: 'raw',
    security: 'tls',
    listener: 'dedicated',
    port: 8444,
    path: '',
    enabled: true,
    ...overrides,
  }
}

describe('inboundFormModel', () => {
  it('hydrates and persists shadowsocks ss_method independently of password regeneration', () => {
    const ib = baseInbound({
      protocol: 'shadowsocks-2022',
      transport: 'raw',
      security: 'none',
      protocol_settings: {
        ...buildProtocolSettings('shadowsocks-2022', createDefaultProtocolDraft('shadowsocks-2022'), {
          vlessEncryption: false,
          isVisionFlow: false,
        })!,
        ss_method: '2022-blake3-chacha20-poly1305',
        ss_network: 'tcp',
      },
    })
    const draft = hydrateProtocolDraft(ib)
    expect(draft.ss_method).toBe('2022-blake3-chacha20-poly1305')
    expect(draft.ss_network).toBe('tcp')

    const built = buildProtocolSettings('shadowsocks-2022', draft, {
      vlessEncryption: false,
      isVisionFlow: false,
    })
    expect(built?.ss_method).toBe('2022-blake3-chacha20-poly1305')
    expect(built?.ss_network).toBe('tcp')
  })

  it('prunes VLESS fallbacks when vlessEncryption is enabled and prunes testseed when not vision', () => {
    const draft = createDefaultProtocolDraft('vless')
    draft.fallbacks = [{ _key: nextDraftRowKey(), name: 'example.com', alpn: 'h2', path: '/ws', dest: '127.0.0.1:8080', xver: '1' }]
    draft.testseed0 = '900'
    draft.testseed1 = '500'
    draft.testseed2 = '900'
    draft.testseed3 = '256'

    const withEnc = buildProtocolSettings('vless', draft, {
      vlessEncryption: true,
      isVisionFlow: false,
    })
    expect(withEnc).toBeNull()

    const withVision = buildProtocolSettings('vless', draft, {
      vlessEncryption: false,
      isVisionFlow: true,
    })
    expect(withVision?.testseed).toEqual([900, 500, 900, 256])
    expect(withVision?.fallbacks).toHaveLength(1)
    expect(withVision?.fallbacks[0]?.dest).toBe('127.0.0.1:8080')
    expect(withVision?.fallbacks[0]?.xver).toBe(1)
  })

  it('round-trips mKCP transport and gates sockopt by supportsSockopt', () => {
    const draft = createDefaultTransportDraft()
    draft.kcp_mtu = '1350'
    draft.kcp_tti = '50'
    draft.kcp_header_type = 'wechat-video'
    draft.kcp_seed = 'secret-seed'
    draft.sockopt.tcp_fast_open = true
    draft.sockopt.mark = '255'

    const withSockopt = buildTransportSettings('mkcp', draft, true)
    expect(withSockopt?.kcp_mtu).toBe(1350)
    expect(withSockopt?.kcp_header_type).toBe('wechat-video')
    expect(withSockopt?.sockopt?.tcp_fast_open).toBe(true)
    expect(withSockopt?.sockopt?.mark).toBe(255)

    const withoutSockopt = buildTransportSettings('mkcp', draft, false)
    expect(withoutSockopt?.sockopt).toBeNull()

    const rehydrated = hydrateTransportDraft(baseInbound({ transport: 'mkcp', transport_settings: withSockopt }))
    expect(rehydrated.kcp_header_type).toBe('wechat-video')
    expect(rehydrated.kcp_seed).toBe('secret-seed')
    expect(rehydrated.sockopt.tcp_fast_open).toBe(true)
    expect(rehydrated.sockopt.mark).toBe('255')
  })

  it('prunes TLS fields when security is reality and preserves REALITY fallback limits', () => {
    const draft = createDefaultSecurityDraft()
    draft.tls_server_name = 'tls.example.com'
    draft.tls_ech_server_keys = 'ech-key'
    draft.reality_spider_x = '/api'
    draft.reality_limit_upload_after = '1024'
    draft.reality_limit_upload_bps = '65536'

    const realitySettings = buildSecuritySettings('reality', draft)
    expect(realitySettings?.tls_server_name).toBeNull()
    expect(realitySettings?.reality_spider_x).toBe('/api')
    expect(realitySettings?.reality_limit_fallback_upload).toEqual({
      after_bytes: 1024,
      bytes_per_sec: 65536,
      burst_bytes_per_sec: null,
    })

    const rehydrated = hydrateSecurityDraft(baseInbound({ security: 'reality', security_settings: realitySettings }))
    expect(rehydrated.reality_spider_x).toBe('/api')
    expect(rehydrated.reality_limit_upload_after).toBe('1024')
    expect(rehydrated.reality_limit_upload_bps).toBe('65536')
  })

  it('assigns unique stable _key to hydrated repeater rows and excludes _key from serialized payloads', () => {
    const vlessDraft = createDefaultProtocolDraft('vless')
    vlessDraft.fallbacks = [
      { _key: nextDraftRowKey(), name: 'a.example.com', alpn: 'h2', path: '/a', dest: '127.0.0.1:8081', xver: '0' },
      { _key: nextDraftRowKey(), name: 'b.example.com', alpn: 'h2', path: '/b', dest: '127.0.0.1:8082', xver: '1' },
    ]
    const vlessSettings = buildProtocolSettings('vless', vlessDraft, {
      vlessEncryption: false,
      isVisionFlow: false,
    })
    expect(vlessSettings?.fallbacks).toHaveLength(2)
    expect('_key' in (vlessSettings?.fallbacks[0] ?? {})).toBe(false)

    const rehydrated = hydrateProtocolDraft(baseInbound({ protocol: 'vless', protocol_settings: vlessSettings }))
    expect(rehydrated.fallbacks[0]?._key).toBeTruthy()
    expect(rehydrated.fallbacks[1]?._key).toBeTruthy()
    expect(rehydrated.fallbacks[0]?._key).not.toBe(rehydrated.fallbacks[1]?._key)
  })

  it('detects non-empty advanced collapsible sections for auto-expand on hydration', () => {
    const emptyProto = createDefaultProtocolDraft('vless')
    const emptyTransport = createDefaultTransportDraft()
    const emptySecurity = createDefaultSecurityDraft()

    expect(hasVlessTestseed(emptyProto)).toBe(false)
    expect(hasAwgObfs(emptyProto)).toBe(false)
    expect(hasRawHttpHeader(emptyTransport)).toBe(false)
    expect(hasXmuxSettings(emptyTransport)).toBe(false)
    expect(hasSockoptValues(emptyTransport.sockopt)).toBe(false)
    expect(hasCustomTlsCert(emptySecurity)).toBe(false)
    expect(hasRealityLimits(emptySecurity)).toBe(false)

    emptyProto.testseed0 = '900'
    emptyProto.awg_jc = '4'
    emptyTransport.raw_http_enabled = true
    emptyTransport.xmux_max_concurrency = '16-32'
    emptyTransport.sockopt.tcp_fast_open = true
    emptySecurity.tls_cert_file = '/etc/ssl/cert.pem'
    emptySecurity.reality_limit_download_bps = '65536'

    expect(hasVlessTestseed(emptyProto)).toBe(true)
    expect(hasAwgObfs(emptyProto)).toBe(true)
    expect(hasRawHttpHeader(emptyTransport)).toBe(true)
    expect(hasXmuxSettings(emptyTransport)).toBe(true)
    expect(hasSockoptValues(emptyTransport.sockopt)).toBe(true)
    expect(hasCustomTlsCert(emptySecurity)).toBe(true)
    expect(hasRealityLimits(emptySecurity)).toBe(true)
  })
})
