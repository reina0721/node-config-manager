import { describe, expect, it } from 'vitest'
import { hasNonDefaultStream, parseOutboundUri } from './parseOutboundUri.ts'

describe('parseOutboundUri', () => {
  it('parses VLESS REALITY with vision flow, spx, and pqv', () => {
    const uri = 'vless://11111111-2222-4333-8444-555555555555@relay.example.com:8443?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=pubkey123&sid=a1b2&spx=%2Fspider&pqv=mldsa65verifykey&flow=xtls-rprx-vision#Tokyo%20REALITY'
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
      reality_spider_x: '/spider',
      reality_mldsa65_verify: 'mldsa65verifykey',
      pinned_peer_cert_sha256: '',
      verify_peer_cert_by_name: '',
      allow_insecure: false,
    })
    expect(hasNonDefaultStream(res!.stream)).toBe(true)
  })

  it('parses VLESS XHTTP with mode, alpn, pcs, and vcn', () => {
    const sha256 = 'a'.repeat(64)
    const uri = `vless://uuid-1@edge.example.com:443?type=xhttp&mode=packet-up&security=tls&sni=edge.example.com&host=cdn.example.com&path=%2Fxhttp&alpn=h2,http/1.1&pcs=${sha256}&vcn=cert.example.com#XHTTP`
    const res = parseOutboundUri(uri)
    expect(res?.stream.transport).toBe('xhttp')
    expect(res?.stream.xhttp_mode).toBe('packet-up')
    expect(res?.stream.path).toBe('/xhttp')
    expect(res?.stream.host).toBe('cdn.example.com')
    expect(res?.stream.alpn).toBe('h2,http/1.1')
    expect(res?.stream.pinned_peer_cert_sha256).toBe(sha256)
    expect(res?.stream.verify_peer_cert_by_name).toBe('cert.example.com')
    expect(hasNonDefaultStream(res!.stream)).toBe(true)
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

  it('parses Trojan with gRPC, pcs, vcn, and allowInsecure', () => {
    const sha256 = 'b'.repeat(64)
    const uri = `trojan://s3cr3t@tr.example.com:443?type=grpc&serviceName=gun&security=tls&sni=tr.example.com&pcs=${sha256}&vcn=tr-cert.example.com&allowInsecure=1#TrojanNode`
    const res = parseOutboundUri(uri)
    expect(res?.protocol).toBe('trojan')
    expect(res?.credential).toBe('s3cr3t')
    expect(res?.stream.transport).toBe('grpc')
    expect(res?.stream.path).toBe('gun')
    expect(res?.stream.pinned_peer_cert_sha256).toBe(sha256)
    expect(res?.stream.verify_peer_cert_by_name).toBe('tr-cert.example.com')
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

  it('parses Hysteria2 URI with pcs and vcn', () => {
    const sha256 = 'c'.repeat(64)
    const res = parseOutboundUri(`hy2://my-auth-token@hy.example.com:8443?sni=hy.example.com&pcs=${sha256}&vcn=hy-cert.example.com&insecure=1#HY2`)
    expect(res?.protocol).toBe('hysteria2')
    expect(res?.address).toBe('hy.example.com')
    expect(res?.port).toBe(8443)
    expect(res?.serverName).toBe('hy.example.com')
    expect(res?.credential).toBe('my-auth-token')
    expect(res?.stream.pinned_peer_cert_sha256).toBe(sha256)
    expect(res?.stream.verify_peer_cert_by_name).toBe('hy-cert.example.com')
    expect(res?.stream.allow_insecure).toBe(true)
  })

  it('parses socks5://, socks5s://, and https:// with username/password', () => {
    const socks = parseOutboundUri('socks5://alice:s3cr3t%21@socks.example.com:1080#My%20SOCKS')
    expect(socks?.protocol).toBe('socks5')
    expect(socks?.address).toBe('socks.example.com')
    expect(socks?.port).toBe(1080)
    expect(socks?.username).toBe('alice')
    expect(socks?.password).toBe('s3cr3t!')
    expect(socks?.serverName).toBe('')
    expect(socks?.name).toBe('My SOCKS')

    const socksTls = parseOutboundUri('socks5s://bob:pw123@tls-socks.example.com:1081?sni=sni.example.com&vcn=peer.example.com#SOCKS%20TLS')
    expect(socksTls?.protocol).toBe('socks5-tls')
    expect(socksTls?.address).toBe('tls-socks.example.com')
    expect(socksTls?.port).toBe(1081)
    expect(socksTls?.username).toBe('bob')
    expect(socksTls?.password).toBe('pw123')
    expect(socksTls?.serverName).toBe('sni.example.com')
    expect(socksTls?.stream.verify_peer_cert_by_name).toBe('peer.example.com')

    const httpsProxy = parseOutboundUri('https://proxyuser:proxypass@proxy.example.com:8443?pcs=deadbeef#HTTPS%20Proxy')
    expect(httpsProxy?.protocol).toBe('https-connect')
    expect(httpsProxy?.address).toBe('proxy.example.com')
    expect(httpsProxy?.port).toBe(8443)
    expect(httpsProxy?.username).toBe('proxyuser')
    expect(httpsProxy?.password).toBe('proxypass')
    expect(httpsProxy?.serverName).toBe('proxy.example.com')
    expect(httpsProxy?.stream.pinned_peer_cert_sha256).toBe('deadbeef')
    expect(httpsProxy?.name).toBe('HTTPS Proxy')
  })

  it('parses wireguard:// URI with peer public key, addresses, mtu, reserved, and psk', () => {
    const uri = 'wireguard://PRIVKEY_BASE64%3D@wg.example.com:51820?publickey=PUBKEY_BASE64%3D&address=172.16.0.2/32,2606:4700:110::2/128&mtu=1280&reserved=1,2,3&keepalive=25&presharedkey=PSK_BASE64%3D&allowedips=0.0.0.0/0,::/0#WARP%20WG'
    const res = parseOutboundUri(uri)
    expect(res).not.toBeNull()
    expect(res?.protocol).toBe('wireguard')
    expect(res?.name).toBe('WARP WG')
    expect(res?.address).toBe('wg.example.com')
    expect(res?.port).toBe(51820)
    expect(res?.serverName).toBe('')
    expect(res?.credential).toBe('PRIVKEY_BASE64=')
    expect(res?.wireguard).toEqual({
      local_addresses: ['172.16.0.2/32', '2606:4700:110::2/128'],
      peer_public_key: 'PUBKEY_BASE64=',
      allowed_ips: ['0.0.0.0/0', '::/0'],
      mtu: 1280,
      reserved: [1, 2, 3],
      keep_alive: 25,
      no_kernel_tun: true,
      pre_shared_key: 'PSK_BASE64=',
    })
  })

  it('rejects wireguard:// reserved when byte count is not 3 or contains out-of-range values', () => {
    const res = parseOutboundUri(
      'wireguard://PRIVKEY@wg.example.com:51820?publickey=PUBKEY&address=172.16.0.2/32&reserved=1,2,999,3',
    )
    expect(res).not.toBeNull()
    expect(res?.wireguard?.reserved).toBeNull()
  })

  it('returns null for unsupported or malformed URIs', () => {
    expect(parseOutboundUri('')).toBeNull()
    expect(parseOutboundUri('ftp://example.com')).toBeNull()
    expect(parseOutboundUri('vmess://not-valid-base64!!!')).toBeNull()
  })
})
