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
  allow_insecure: boolean
}

export interface ParsedOutboundUri {
  name: string
  protocol: SingleEgressProtocol
  address: string
  port: number
  serverName: string
  credential: string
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
      allow_insecure: parseBoolParam(params.get('insecure') ?? params.get('allowInsecure')),
    },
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
    || stream.allow_insecure,
  )
}
