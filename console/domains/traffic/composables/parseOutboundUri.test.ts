import { describe, expect, it } from 'vitest'
import { hasNonDefaultStream, parseOutboundUri } from './parseOutboundUri.ts'

describe('parseOutboundUri', () => {
  it('parses VLESS REALITY with vision flow', () => {
    const uri = 'vless://11111111-2222-4333-8444-555555555555@relay.example.com:8443?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=pubkey123&sid=a1b2&flow=xtls-rprx-vision#Tokyo%20REALITY'
    const res = parseOutboundUri(uri)
    expect(res).not.toBeNull()
    expect(res?.protocol).toBe('vless')
    expect(res?.name).toBe('Tokyo REALITY')
    expect(res?.address).toBe('relay.example.com')
    expect(res?.port).toBe(8443)
    expect(res?.serverName).toBe('www.microsoft.com')
    expect(res?.credential).toBe('11111111-2222-4333-8444-555555555555')
    expect(res?.stream).toEqual({
      transport: 'raw',
      security: 'reality',
      path: '',
      host: '',
      xhttp_mode: '',
      flow: 'vision',
      fingerprint: 'chrome',
      alpn: '',
      reality_public_key: 'pubkey123',
      reality_short_id: 'a1b2',
      allow_insecure: false,
    })
    expect(hasNonDefaultStream(res!.stream)).toBe(true)
  })

  it('parses VLESS XHTTP with mode and alpn', () => {
    const uri = 'vless://uuid-1@edge.example.com:443?type=xhttp&mode=packet-up&security=tls&sni=edge.example.com&host=cdn.example.com&path=%2Fxhttp&alpn=h2,http/1.1#XHTTP'
    const res = parseOutboundUri(uri)
    expect(res?.stream.transport).toBe('xhttp')
    expect(res?.stream.xhttp_mode).toBe('packet-up')
    expect(res?.stream.path).toBe('/xhttp')
    expect(res?.stream.host).toBe('cdn.example.com')
    expect(res?.stream.alpn).toBe('h2,http/1.1')
  })

  it('parses VMess base64 JSON', () => {
    const payload = btoa(JSON.stringify({
      ps: 'SG VMess',
      add: 'sg.example.com',
      port: '443',
      id: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
      net: 'ws',
      host: 'ws.example.com',
      path: '/vmess',
      tls: 'tls',
      sni: 'sg.example.com',
      fp: 'safari',
    }))
    const res = parseOutboundUri(`vmess://${payload}`)
    expect(res?.protocol).toBe('vmess')
    expect(res?.name).toBe('SG VMess')
    expect(res?.address).toBe('sg.example.com')
    expect(res?.port).toBe(443)
    expect(res?.credential).toBe('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee')
    expect(res?.stream.transport).toBe('ws')
    expect(res?.stream.security).toBe('tls')
    expect(res?.stream.path).toBe('/vmess')
    expect(res?.stream.host).toBe('ws.example.com')
    expect(res?.stream.fingerprint).toBe('safari')
  })

  it('parses Trojan with gRPC and allowInsecure', () => {
    const uri = 'trojan://s3cr3t@tr.example.com:443?type=grpc&serviceName=gun&security=tls&sni=tr.example.com&allowInsecure=1#TrojanNode'
    const res = parseOutboundUri(uri)
    expect(res?.protocol).toBe('trojan')
    expect(res?.credential).toBe('s3cr3t')
    expect(res?.stream.transport).toBe('grpc')
    expect(res?.stream.path).toBe('gun')
    expect(res?.stream.allow_insecure).toBe(true)
  })

  it('parses Shadowsocks SIP002 and SS-2022', () => {
    const ss2022UserInfo = btoa('2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==')
    const res = parseOutboundUri(`ss://${ss2022UserInfo}@ss.example.com:9000#SS2022`)
    expect(res?.protocol).toBe('shadowsocks-2022')
    expect(res?.address).toBe('ss.example.com')
    expect(res?.port).toBe(9000)
    expect(res?.credential).toBe('AAAAAAAAAAAAAAAAAAAAAA==')
    expect(res?.name).toBe('SS2022')
  })

  it('parses Hysteria2 URI', () => {
    const res = parseOutboundUri('hy2://my-auth-token@hy.example.com:8443?sni=hy.example.com&insecure=1#HY2')
    expect(res?.protocol).toBe('hysteria2')
    expect(res?.address).toBe('hy.example.com')
    expect(res?.port).toBe(8443)
    expect(res?.serverName).toBe('hy.example.com')
    expect(res?.credential).toBe('my-auth-token')
    expect(res?.stream.allow_insecure).toBe(true)
  })

  it('returns null for unsupported or malformed URIs', () => {
    expect(parseOutboundUri('')).toBeNull()
    expect(parseOutboundUri('https://example.com')).toBeNull()
    expect(parseOutboundUri('vmess://not-valid-base64!!!')).toBeNull()
  })
})
