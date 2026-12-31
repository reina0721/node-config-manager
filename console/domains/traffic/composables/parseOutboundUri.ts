import type {
  EgressProtocol,
  OutboundSecurity,
  OutboundTransport,
  VlessFlow,
  XhttpMode,
} from '../api/trafficApi.ts'

export type SingleEgressProtocol = Exclude<EgressProtocol, 'round-robin' | 'least-ping'>

export interface ParsedOutboundStream {
  transport: '' | OutboundTransport
  security: '' | OutboundSecurity
  path: string
  host: string
  xhttp_mode: '' | XhttpMode
  flow: '' | VlessFlow
  fingerprint: string
  alpn: string
  reality_public_key: string
  reality_short_id: string
  reality_spider_x: string
  reality_mldsa65_verify: string
  pinned_peer_cert_sha256: string
  verify_peer_cert_by_name: string
  allow_insecure: boolean
}

export interface ParsedOutboundWireguard {
  local_addresses: string[]
  peer_public_key: string
  allowed_ips: string[]
  mtu: number | null
  reserved: number[] | null
  keep_alive: number | null
  no_kernel_tun: boolean
  pre_shared_key: string
}

export interface ParsedOutboundUri {
  name: string
  protocol: SingleEgressProtocol
  address: string
  port: number
  serverName: string
  credential: string
  username?: string
  password?: string
  wireguard?: ParsedOutboundWireguard
  stream: ParsedOutboundStream
}

function emptyStream(): ParsedOutboundStream {
  return {
    transport: '',
    security: '',
    path: '',
    host: '',
    xhttp_mode: '',
    flow: '',
    fingerprint: '',
    alpn: '',
    reality_public_key: '',
    reality_short_id: '',
    reality_spider_x: '',
    reality_mldsa65_verify: '',
    pinned_peer_cert_sha256: '',
    verify_peer_cert_by_name: '',
    allow_insecure: false,
  }
}

function decodeBase64Utf8(raw: string): string {
  const normalized = raw.trim().replace(/-/g, '+').replace(/_/g, '/')
  const padded = normalized.padEnd(normalized.length + ((4 - (normalized.length % 4)) % 4), '=')
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return new TextDecoder().decode(bytes)
}

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

function stripIpv6Brackets(host: string): string {
  if (host.startsWith('[') && host.endsWith(']')) {
    return host.slice(1, -1)
  }
  return host
}

function mapTransport(raw: string | null | undefined): '' | OutboundTransport {
  const norm = (raw ?? '').trim().toLowerCase()
  if (norm === 'tcp' || norm === 'raw') return 'raw'
  if (norm === 'ws' || norm === 'websocket') return 'ws'
  if (norm === 'grpc') return 'grpc'
  if (norm === 'xhttp' || norm === 'splithttp') return 'xhttp'
  if (norm === 'httpupgrade') return 'httpupgrade'
  return ''
}

function mapSecurity(raw: string | null | undefined): '' | OutboundSecurity {
  const norm = (raw ?? '').trim().toLowerCase()
  if (norm === 'none') return 'none'
  if (norm === 'tls') return 'tls'
  if (norm === 'reality') return 'reality'
  return ''
}

function mapXhttpMode(raw: string | null | undefined): '' | XhttpMode {
  const norm = (raw ?? '').trim().toLowerCase()
  if (norm === 'auto' || norm === 'packet-up' || norm === 'stream-up' || norm === 'stream-one') {
    return norm
  }
  return ''
}

function mapFlow(raw: string | null | undefined): '' | VlessFlow {
  const norm = (raw ?? '').trim().toLowerCase()
  if (norm === 'vision' || norm === 'xtls-rprx-vision' || norm === 'xtls-rprx-vision-udp443') {
    return 'vision'
  }
  if (norm === 'none') return 'none'
  return ''
}

function parseBoolParam(raw: string | null): boolean {
  if (!raw) return false
  const norm = raw.trim().toLowerCase()
  return norm === '1' || norm === 'true' || norm === 'yes'
}

function parsePort(raw: string | number | undefined, fallback: number): number {
  const num = typeof raw === 'number' ? raw : Number.parseInt(String(raw ?? ''), 10)
  if (Number.isFinite(num) && num >= 1 && num <= 65535) return num
  return fallback
}

function getParamCI(params: URLSearchParams, ...names: string[]): string {
  const lowerMap = new Map<string, string>()
  for (const [k, v] of params.entries()) {
    const lk = k.toLowerCase()
    if (!lowerMap.has(lk)) lowerMap.set(lk, v)
  }
  for (const name of names) {
    const val = lowerMap.get(name.toLowerCase())
    if (val !== undefined && val !== '') return val
  }
  return ''
}

function parseVlessOrTrojan(raw: string, protocol: 'vless' | 'trojan'): ParsedOutboundUri | null {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    return null
  }
  const address = stripIpv6Brackets(url.hostname.trim())
  if (!address) return null

  const port = parsePort(url.port, 443)
  const credential = safeDecodeURIComponent(url.username)
  const name = safeDecodeURIComponent(url.hash.replace(/^#/, '')).trim()
  const params = url.searchParams

  const transport = mapTransport(params.get('type'))
  const security = mapSecurity(params.get('security'))
  const path = params.get('path') || params.get('serviceName') || ''
  const host = params.get('host') || ''
  const sni = params.get('sni') || params.get('peer') || ''
  const serverName = sni || (security === 'none' ? '' : (host || address))

  const stream: ParsedOutboundStream = {
    transport,
    security,
    path,
    host,
    xhttp_mode: transport === 'xhttp' ? mapXhttpMode(params.get('mode')) : '',
    flow: protocol === 'vless' ? mapFlow(params.get('flow')) : '',
    fingerprint: params.get('fp') || '',
    alpn: params.get('alpn') || '',
    reality_public_key: params.get('pbk') || '',
    reality_short_id: params.get('sid') || '',
    reality_spider_x: params.get('spx') || '',
    reality_mldsa65_verify: params.get('pqv') || '',
    pinned_peer_cert_sha256: params.get('pcs') || '',
    verify_peer_cert_by_name: params.get('vcn') || '',
    allow_insecure: parseBoolParam(params.get('allowInsecure') ?? params.get('insecure')),
  }

  return {
    name,
    protocol,
    address,
    port,
    serverName,
    credential,
    stream,
  }
}

function parseVmess(raw: string): ParsedOutboundUri | null {
  const payload = raw.slice('vmess://'.length).trim()
  if (!payload) return null
  let parsed: Record<string, unknown>
  try {
    const decoded = decodeBase64Utf8(payload)
    const json = JSON.parse(decoded)
    if (!json || typeof json !== 'object' || Array.isArray(json)) return null
    parsed = json as Record<string, unknown>
  } catch {
    return null
  }

  const address = typeof parsed.add === 'string' ? stripIpv6Brackets(parsed.add.trim()) : ''
  if (!address) return null

  const port = parsePort(parsed.port as string | number | undefined, 443)
  const credential = typeof parsed.id === 'string' ? parsed.id.trim() : ''
  const name = typeof parsed.ps === 'string' ? parsed.ps.trim() : ''
  const transport = mapTransport(typeof parsed.net === 'string' ? parsed.net : '')
  const tlsRaw = typeof parsed.tls === 'string' ? parsed.tls.trim().toLowerCase() : ''
  const security: '' | OutboundSecurity = tlsRaw === 'tls' ? 'tls' : (tlsRaw === '' || tlsRaw === 'none' ? 'none' : '')
  const host = typeof parsed.host === 'string' ? parsed.host.trim() : ''
  const path = typeof parsed.path === 'string' ? parsed.path.trim() : ''
  const sni = typeof parsed.sni === 'string' ? parsed.sni.trim() : ''
  const fp = typeof parsed.fp === 'string' ? parsed.fp.trim() : ''
  const alpn = typeof parsed.alpn === 'string' ? parsed.alpn.trim() : ''
  const serverName = sni || (security === 'tls' ? (host || address) : '')

  return {
    name,
    protocol: 'vmess',
    address,
    port,
    serverName,
    credential,
    stream: {
      ...emptyStream(),
      transport,
      security,
      path,
      host,
      fingerprint: fp,
      alpn,
    },
  }
}

function parseShadowsocks(raw: string): ParsedOutboundUri | null {
  const hashIdx = raw.indexOf('#')
  const name = hashIdx >= 0 ? safeDecodeURIComponent(raw.slice(hashIdx + 1)).trim() : ''
  let body = (hashIdx >= 0 ? raw.slice(0, hashIdx) : raw).slice('ss://'.length).trim()
  const queryIdx = body.indexOf('?')
  if (queryIdx >= 0) {
    body = body.slice(0, queryIdx)
  }
  if (!body) return null

  let method = ''
  let password: string
  let hostPort: string

  const atIdx = body.lastIndexOf('@')
  if (atIdx >= 0) {
    const userInfoRaw = body.slice(0, atIdx)
    hostPort = body.slice(atIdx + 1)
    let userInfo = safeDecodeURIComponent(userInfoRaw)
    if (!userInfo.includes(':')) {
      try {
        userInfo = decodeBase64Utf8(userInfoRaw)
      } catch {
        // Keep raw userInfo if not base64
      }
    }
    const colonIdx = userInfo.indexOf(':')
    if (colonIdx >= 0) {
      method = userInfo.slice(0, colonIdx)
      password = userInfo.slice(colonIdx + 1)
    } else {
      password = userInfo
    }
  } else {
    // Legacy format: ss://base64(method:password@host:port)
    let decoded: string
    try {
      decoded = decodeBase64Utf8(body)
    } catch {
      return null
    }
    const decAtIdx = decoded.lastIndexOf('@')
    if (decAtIdx < 0) return null
    const userInfo = decoded.slice(0, decAtIdx)
    hostPort = decoded.slice(decAtIdx + 1)
    const colonIdx = userInfo.indexOf(':')
    if (colonIdx >= 0) {
      method = userInfo.slice(0, colonIdx)
      password = userInfo.slice(colonIdx + 1)
    } else {
      password = userInfo
    }
  }

  let address: string
  let port = 443
  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']')
    if (closeIdx < 0) return null
    address = hostPort.slice(1, closeIdx).trim()
    const rest = hostPort.slice(closeIdx + 1)
    if (rest.startsWith(':')) {
      port = parsePort(rest.slice(1), 443)
    }
  } else {
    const colonIdx = hostPort.lastIndexOf(':')
    if (colonIdx < 0) return null
    address = hostPort.slice(0, colonIdx).trim()
    port = parsePort(hostPort.slice(colonIdx + 1), 443)
  }
  if (!address) return null

  const isSs2022 = method.toLowerCase().startsWith('2022-')
  return {
    name,
    protocol: isSs2022 ? 'shadowsocks-2022' : 'shadowsocks',
    address,
    port,
    serverName: '',
    credential: password,
    stream: emptyStream(),
  }
}

function parseHysteria2(raw: string): ParsedOutboundUri | null {
  const normalized = raw.replace(/^hysteria2:\/\//i, 'hy2://')
  let url: URL
  try {
    url = new URL(normalized)
  } catch {
    return null
  }
  const address = stripIpv6Brackets(url.hostname.trim())
  if (!address) return null

  const port = parsePort(url.port, 443)
  const user = safeDecodeURIComponent(url.username)
  const pass = safeDecodeURIComponent(url.password)
  const credential = pass ? `${user}:${pass}` : user
  const name = safeDecodeURIComponent(url.hash.replace(/^#/, '')).trim()
  const params = url.searchParams
  const sni = params.get('sni') || address

  return {
    name,
    protocol: 'hysteria2',
    address,
    port,
    serverName: sni,
    credential,
    stream: {
      ...emptyStream(),
      alpn: params.get('alpn') || '',
      pinned_peer_cert_sha256: params.get('pcs') || '',
      verify_peer_cert_by_name: params.get('vcn') || '',
      allow_insecure: parseBoolParam(params.get('insecure') ?? params.get('allowInsecure')),
    },
  }
}

function parseSocksOrHttps(
  raw: string,
  protocol: 'socks5' | 'socks5-tls' | 'https-connect',
): ParsedOutboundUri | null {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    return null
  }
  const address = stripIpv6Brackets(url.hostname.trim())
  if (!address) return null

  const defaultPort = protocol === 'https-connect' ? 443 : 1080
  const port = parsePort(url.port, defaultPort)
  const name = safeDecodeURIComponent(url.hash.replace(/^#/, '')).trim()
  const params = url.searchParams

  let username = safeDecodeURIComponent(url.username)
  let password = safeDecodeURIComponent(url.password)
  if (username && !password && protocol !== 'https-connect') {
    try {
      const decoded = decodeBase64Utf8(url.username)
      const colonIdx = decoded.indexOf(':')
      if (colonIdx > 0 && /^[\x20-\x7E]+$/.test(decoded)) {
        username = decoded.slice(0, colonIdx)
        password = decoded.slice(colonIdx + 1)
      }
    } catch {
      // Keep literal username
    }
  }

  const usesTls = protocol === 'socks5-tls' || protocol === 'https-connect'
  const serverName = usesTls ? (params.get('sni') || address) : ''

  return {
    name,
    protocol,
    address,
    port,
    serverName,
    credential: '',
    username,
    password,
    stream: {
      ...emptyStream(),
      fingerprint: usesTls ? (params.get('fp') || '') : '',
      alpn: usesTls ? (params.get('alpn') || '') : '',
      pinned_peer_cert_sha256: usesTls ? (params.get('pcs') || '') : '',
      verify_peer_cert_by_name: usesTls ? (params.get('vcn') || '') : '',
      allow_insecure: usesTls
        ? parseBoolParam(params.get('allowInsecure') ?? params.get('insecure'))
        : false,
    },
  }
}

function parseWireguard(raw: string): ParsedOutboundUri | null {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    return null
  }
  const address = stripIpv6Brackets(url.hostname.trim())
  if (!address) return null

  const port = parsePort(url.port, 51820)
  const secretKey = safeDecodeURIComponent(url.username).trim()
  const name = safeDecodeURIComponent(url.hash.replace(/^#/, '')).trim()
  const params = url.searchParams

  const peerPublicKey = getParamCI(params, 'publickey', 'pbk', 'peer_public_key').trim()
  const localAddressesRaw = getParamCI(params, 'address', 'addresses', 'localaddress', 'local_addresses')
  const local_addresses = localAddressesRaw
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

  const allowedIpsRaw = getParamCI(params, 'allowedips', 'allowed_ips')
  const allowed_ips = allowedIpsRaw
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)

  const mtuRaw = getParamCI(params, 'mtu')
  const mtuNum = mtuRaw ? Number.parseInt(mtuRaw, 10) : Number.NaN
  const mtu = Number.isFinite(mtuNum) && mtuNum >= 576 && mtuNum <= 9000 ? mtuNum : null

  const reservedRaw = getParamCI(params, 'reserved')
  let reserved: number[] | null = null
  if (reservedRaw) {
    const rawParts = reservedRaw.split(',').map(s => s.trim())
    const parsedParts = rawParts.map(s => (/^\d+$/.test(s) ? Number.parseInt(s, 10) : Number.NaN))
    if (
      rawParts.length === 3
      && parsedParts.every(n => Number.isFinite(n) && n >= 0 && n <= 255)
    ) {
      reserved = parsedParts
    }
  }

  const keepAliveRaw = getParamCI(params, 'keepalive', 'keep_alive')
  const keepAliveNum = keepAliveRaw ? Number.parseInt(keepAliveRaw, 10) : Number.NaN
  const keep_alive = Number.isFinite(keepAliveNum) && keepAliveNum >= 0 && keepAliveNum <= 65535
    ? keepAliveNum
    : null

  const noKernelTunRaw = getParamCI(params, 'nokerneltun', 'no_kernel_tun')
  const no_kernel_tun = noKernelTunRaw ? parseBoolParam(noKernelTunRaw) : true
  const pre_shared_key = getParamCI(params, 'presharedkey', 'psk', 'pre_shared_key').trim()

  return {
    name,
    protocol: 'wireguard',
    address,
    port,
    serverName: '',
    credential: secretKey,
    wireguard: {
      local_addresses,
      peer_public_key: peerPublicKey,
      allowed_ips,
      mtu,
      reserved,
      keep_alive,
      no_kernel_tun,
      pre_shared_key,
    },
    stream: emptyStream(),
  }
}

export function parseOutboundUri(rawInput: string): ParsedOutboundUri | null {
  const trimmed = rawInput.trim()
  if (!trimmed) return null
  const lower = trimmed.toLowerCase()
  if (lower.startsWith('vless://')) return parseVlessOrTrojan(trimmed, 'vless')
  if (lower.startsWith('trojan://')) return parseVlessOrTrojan(trimmed, 'trojan')
  if (lower.startsWith('vmess://')) return parseVmess(trimmed)
  if (lower.startsWith('ss://')) return parseShadowsocks(trimmed)
  if (lower.startsWith('hy2://') || lower.startsWith('hysteria2://')) return parseHysteria2(trimmed)
  if (lower.startsWith('socks5://')) return parseSocksOrHttps(trimmed, 'socks5')
  if (lower.startsWith('socks5s://')) return parseSocksOrHttps(trimmed, 'socks5-tls')
  if (lower.startsWith('https://')) return parseSocksOrHttps(trimmed, 'https-connect')
  if (lower.startsWith('wireguard://')) return parseWireguard(trimmed)
  return null
}

export function hasNonDefaultStream(stream: ParsedOutboundStream): boolean {
  return Boolean(
    stream.transport
    || stream.security
    || stream.path
    || stream.host
    || stream.xhttp_mode
    || stream.flow
    || stream.fingerprint
    || stream.alpn
    || stream.reality_public_key
    || stream.reality_short_id
    || stream.reality_spider_x
    || stream.reality_mldsa65_verify
    || stream.pinned_peer_cert_sha256
    || stream.verify_peer_cert_by_name
    || stream.allow_insecure,
  )
}
