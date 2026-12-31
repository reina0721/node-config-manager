import type {
  CatalogueTransport,
  HysteriaCongestion,
  HysteriaMasqueradeKind,
  Inbound,
  InboundFallback,
  InboundProtocolSettings,
  InboundSecuritySettings,
  InboundTransportSettings,
  MixedAuth,
  MkcpHeaderType,
  Protocol,
  ProxyAccountCred,
  RawHttpHeaderObfs,
  RealityLimitFallback,
  Security,
  SockoptSettings,
  TunnelNetwork,
  WireguardPeer,
  XmuxSettings,
} from '../../api/accessApi.ts'

let draftRowKeySeq = 0

export function nextDraftRowKey(): string {
  draftRowKeySeq += 1
  return `row-${draftRowKeySeq}`
}

export interface FallbackDraft {
  _key: string
  name: string
  alpn: string
  path: string
  dest: string
  xver: string
}

export interface AccountCredDraft {
  _key: string
  user: string
  pass: string
}

export interface WgPeerDraft {
  _key: string
  public_key: string
  pre_shared_key: string
  endpoint: string
  keep_alive: string
  allowed_ips: string
  email: string
}

export interface KvPairDraft {
  _key: string
  key: string
  value: string
}

export interface InboundProtocolDraft {
  // VLESS
  testseed0: string
  testseed1: string
  testseed2: string
  testseed3: string
  // VLESS & Trojan
  fallbacks: FallbackDraft[]
  // VMess
  default_level: string
  // Shadowsocks / Shadowsocks-2022
  ss_method: string
  ss_network: TunnelNetwork
  // WireGuard
  wg_mtu: string
  wg_addresses: string
  wg_reserved: string
  wg_remote_dns: string
  wg_no_kernel_tun: boolean
  wg_peers: WgPeerDraft[]
  // Hysteria2
  hy2_udp_idle_timeout_secs: string
  hy2_congestion: '' | HysteriaCongestion
  hy2_brutal_up_mbps: string
  hy2_brutal_down_mbps: string
  hy2_salamander_password: string
  hy2_udphop_ports: string
  hy2_udphop_interval: string
  hy2_masq_kind: HysteriaMasqueradeKind
  hy2_masq_dir: string
  hy2_masq_url: string
  hy2_masq_rewrite_host: boolean
  hy2_masq_status_code: string
  hy2_masq_content: string
  // HTTP / Mixed
  accounts: AccountCredDraft[]
  http_allow_transparent: boolean
  mixed_auth: MixedAuth
  mixed_udp: boolean
  mixed_ip: string
  // Tunnel / Tun / HTTP / Mixed shared
  user_level: string
  tunnel_follow_redirect: boolean
  tunnel_port_map: KvPairDraft[]
  // MASQUE
  masque_addresses: string
  masque_mtu: string
  // TUN
  tun_mtu: string
  tun_dns: string
  tun_auto_system_routing: string
  tun_auto_outbounds_interface: string
  // TUIC
  tuic_congestion_control: string
  tuic_zero_rtt_handshake: boolean
  tuic_alpn: string
  // AmneziaWG
  awg_mtu: string
  awg_subnet: string
  awg_jc: string
  awg_jmin: string
  awg_jmax: string
  awg_s1: string
  awg_s2: string
  awg_h1: string
  awg_h2: string
  awg_h3: string
  awg_h4: string
  // MTProto
  mtproto_fake_tls_domain: string
  mtproto_max_connections: string
  mtproto_accept_proxy_protocol: boolean
}

export interface SockoptDraft {
  mark: string
  tcp_fast_open: boolean
  tproxy: string
  accept_proxy_protocol: boolean
  domain_strategy: string
  dialer_proxy: string
  tcp_keep_alive_interval: string
  tcp_keep_alive_idle: string
  tcp_congestion: string
  tcp_window_clamp: string
  tcp_max_seg: string
  tcp_user_timeout: string
  tcp_mptcp: boolean
  v6only: boolean
  penetrate: boolean
  interface: string
  trusted_x_forwarded_for: string
}

export interface InboundTransportDraft {
  accept_proxy_protocol: boolean
  host: string
  headers: string
  // RAW HTTP Header Obfs
  raw_http_enabled: boolean
  raw_http_version: string
  raw_http_method: string
  raw_http_paths: string
  raw_http_headers: string
  raw_http_response_version: string
  raw_http_response_status: string
  raw_http_response_reason: string
  raw_http_response_headers: string
  // XHTTP
  x_padding_bytes: string
  no_grpc_header: boolean
  no_sse_header: boolean
  sc_max_each_post_bytes: string
  sc_min_posts_interval_ms: string
  sc_max_buffered_posts: string
  sc_stream_up_server_secs: string
  server_max_header_bytes: string
  xmux_max_concurrency: string
  xmux_max_connections: string
  xmux_c_max_reuse_times: string
  xmux_h_max_request_times: string
  xmux_h_max_reusable_secs: string
  xmux_h_keep_alive_period: string
  // WS
  ws_heartbeat_period: string
  // gRPC
  grpc_service_name: string
  grpc_authority: string
  grpc_multi_mode: boolean
  grpc_idle_timeout: string
  grpc_health_check_timeout: string
  grpc_permit_without_stream: boolean
  grpc_initial_windows_size: string
  // mKCP
  kcp_mtu: string
  kcp_tti: string
  kcp_uplink_capacity: string
  kcp_downlink_capacity: string
  kcp_cwnd_multiplier: string
  kcp_max_sending_window: string
  kcp_header_type: '' | MkcpHeaderType
  kcp_seed: string
  // Sockopt
  sockopt: SockoptDraft
}

export interface InboundSecurityDraft {
  // TLS
  tls_server_name: string
  tls_alpn: string[]
  tls_min_version: string
  tls_max_version: string
  tls_cipher_suites: string
  tls_curve_preferences: string[]
  tls_reject_unknown_sni: boolean
  tls_enable_session_resumption: boolean
  tls_ech_server_keys: string
  tls_cert_file: string
  tls_key_file: string
  tls_ocsp_stapling: string
  // REALITY
  reality_show: boolean
  reality_min_client_ver: string
  reality_max_client_ver: string
  reality_max_time_diff: string
  reality_spider_x: string
  reality_limit_upload_after: string
  reality_limit_upload_bps: string
  reality_limit_upload_burst: string
  reality_limit_download_after: string
  reality_limit_download_bps: string
  reality_limit_download_burst: string
}

export const FALLBACK_SS_AEAD_METHODS = [
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  'xchacha20-ietf-poly1305',
] as const

export const FALLBACK_SS2022_METHODS = [
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
] as const

export const TLS_ALPN_OPTIONS = ['h3', 'h2', 'http/1.1'] as const
export const TLS_CURVE_OPTIONS = ['X25519MLKEM768', 'X25519', 'CurveP256', 'CurveP384'] as const

export function splitList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map(s => s.trim())
    .filter(Boolean)
}

export function parseOptInt(raw: string): number | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const n = Number.parseInt(trimmed, 10)
  return Number.isFinite(n) ? n : null
}

export function parseKeyValueLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const sep = trimmed.includes(':') ? ':' : '='
    const idx = trimmed.indexOf(sep)
    if (idx <= 0) continue
    const k = trimmed.slice(0, idx).trim()
    const v = trimmed.slice(idx + 1).trim()
    if (k) out[k] = v
  }
  return out
}

export function formatKeyValueLines(map?: Record<string, string> | null): string {
  if (!map) return ''
  return Object.entries(map)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n')
}

export function parseHeaderArrayLines(raw: string): Record<string, string[]> {
  const out: Record<string, string[]> = {}
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const idx = trimmed.indexOf(':')
    if (idx <= 0) continue
    const k = trimmed.slice(0, idx).trim()
    const v = trimmed.slice(idx + 1).trim()
    if (!k) continue
    const existing = out[k]
    if (existing) existing.push(v)
    else out[k] = [v]
  }
  return out
}

export function formatHeaderArrayLines(map?: Record<string, string[]> | null): string {
  if (!map) return ''
  const lines: string[] = []
  for (const [k, vals] of Object.entries(map)) {
    for (const v of vals) {
      lines.push(`${k}: ${v}`)
    }
  }
  return lines.join('\n')
}

export function generateRandomPassword(length = 24): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
  const bytes = new Uint8Array(length)
  crypto.getRandomValues(bytes)
  let out = ''
  for (const b of bytes) {
    out += alphabet[b % alphabet.length]!
  }
  return out
}

export function createDefaultSockoptDraft(): SockoptDraft {
  return {
    mark: '',
    tcp_fast_open: false,
    tproxy: '',
    accept_proxy_protocol: false,
    domain_strategy: '',
    dialer_proxy: '',
    tcp_keep_alive_interval: '',
    tcp_keep_alive_idle: '',
    tcp_congestion: '',
    tcp_window_clamp: '',
    tcp_max_seg: '',
    tcp_user_timeout: '',
    tcp_mptcp: false,
    v6only: false,
    penetrate: false,
    interface: '',
    trusted_x_forwarded_for: '',
  }
}

export function createDefaultProtocolDraft(protocol: Protocol = 'vless'): InboundProtocolDraft {
  return {
    testseed0: '',
    testseed1: '',
    testseed2: '',
    testseed3: '',
    fallbacks: [],
    default_level: '',
    ss_method: protocol === 'shadowsocks' ? 'aes-256-gcm' : '2022-blake3-aes-128-gcm',
    ss_network: 'both',
    wg_mtu: '1420',
    wg_addresses: '',
    wg_reserved: '',
    wg_remote_dns: '',
    wg_no_kernel_tun: false,
    wg_peers: [],
    hy2_udp_idle_timeout_secs: '',
    hy2_congestion: '',
    hy2_brutal_up_mbps: '',
    hy2_brutal_down_mbps: '',
    hy2_salamander_password: '',
    hy2_udphop_ports: '',
    hy2_udphop_interval: '',
    hy2_masq_kind: 'none',
    hy2_masq_dir: '',
    hy2_masq_url: '',
    hy2_masq_rewrite_host: false,
    hy2_masq_status_code: '',
    hy2_masq_content: '',
    accounts: [],
    http_allow_transparent: false,
    mixed_auth: 'noauth',
    mixed_udp: true,
    mixed_ip: '',
    user_level: '',
    tunnel_follow_redirect: false,
    tunnel_port_map: [],
    masque_addresses: '',
    masque_mtu: '',
    tun_mtu: '',
    tun_dns: '',
    tun_auto_system_routing: '',
    tun_auto_outbounds_interface: '',
    tuic_congestion_control: 'bbr',
    tuic_zero_rtt_handshake: false,
    tuic_alpn: '',
    awg_mtu: '',
    awg_subnet: '',
    awg_jc: '',
    awg_jmin: '',
    awg_jmax: '',
    awg_s1: '',
    awg_s2: '',
    awg_h1: '',
    awg_h2: '',
    awg_h3: '',
    awg_h4: '',
    mtproto_fake_tls_domain: '',
    mtproto_max_connections: '',
    mtproto_accept_proxy_protocol: false,
  }
}

export function createDefaultTransportDraft(): InboundTransportDraft {
  return {
    accept_proxy_protocol: false,
    host: '',
    headers: '',
    raw_http_enabled: false,
    raw_http_version: '',
    raw_http_method: '',
    raw_http_paths: '',
    raw_http_headers: '',
    raw_http_response_version: '',
    raw_http_response_status: '',
    raw_http_response_reason: '',
    raw_http_response_headers: '',
    x_padding_bytes: '',
    no_grpc_header: false,
    no_sse_header: false,
    sc_max_each_post_bytes: '',
    sc_min_posts_interval_ms: '',
    sc_max_buffered_posts: '',
    sc_stream_up_server_secs: '',
    server_max_header_bytes: '',
    xmux_max_concurrency: '',
    xmux_max_connections: '',
    xmux_c_max_reuse_times: '',
    xmux_h_max_request_times: '',
    xmux_h_max_reusable_secs: '',
    xmux_h_keep_alive_period: '',
    ws_heartbeat_period: '',
    grpc_service_name: '',
    grpc_authority: '',
    grpc_multi_mode: false,
    grpc_idle_timeout: '',
    grpc_health_check_timeout: '',
    grpc_permit_without_stream: false,
    grpc_initial_windows_size: '',
    kcp_mtu: '',
    kcp_tti: '',
    kcp_uplink_capacity: '',
    kcp_downlink_capacity: '',
    kcp_cwnd_multiplier: '',
    kcp_max_sending_window: '',
    kcp_header_type: '',
    kcp_seed: '',
    sockopt: createDefaultSockoptDraft(),
  }
}

export function createDefaultSecurityDraft(): InboundSecurityDraft {
  return {
    tls_server_name: '',
    tls_alpn: [],
    tls_min_version: '',
    tls_max_version: '',
    tls_cipher_suites: '',
    tls_curve_preferences: [],
    tls_reject_unknown_sni: false,
    tls_enable_session_resumption: false,
    tls_ech_server_keys: '',
    tls_cert_file: '',
    tls_key_file: '',
    tls_ocsp_stapling: '',
    reality_show: false,
    reality_min_client_ver: '',
    reality_max_client_ver: '',
    reality_max_time_diff: '',
    reality_spider_x: '',
    reality_limit_upload_after: '',
    reality_limit_upload_bps: '',
    reality_limit_upload_burst: '',
    reality_limit_download_after: '',
    reality_limit_download_bps: '',
    reality_limit_download_burst: '',
  }
}

export function hydrateProtocolDraft(ib: Inbound): InboundProtocolDraft {
  const draft = createDefaultProtocolDraft(ib.protocol)
  const ps = ib.protocol_settings
  if (!ps) return draft

  if (ps.testseed && ps.testseed.length >= 4) {
    draft.testseed0 = String(ps.testseed[0] ?? '')
    draft.testseed1 = String(ps.testseed[1] ?? '')
    draft.testseed2 = String(ps.testseed[2] ?? '')
    draft.testseed3 = String(ps.testseed[3] ?? '')
  }
  draft.fallbacks = (ps.fallbacks ?? []).map(fb => ({
    _key: nextDraftRowKey(),
    name: fb.name ?? '',
    alpn: fb.alpn ?? '',
    path: fb.path ?? '',
    dest: fb.dest ?? '',
    xver: fb.xver !== null && fb.xver !== undefined ? String(fb.xver) : '0',
  }))
  draft.default_level = ps.default_level !== null && ps.default_level !== undefined ? String(ps.default_level) : ''
  if (ps.ss_method) draft.ss_method = ps.ss_method
  if (ps.ss_network) draft.ss_network = ps.ss_network

  draft.wg_mtu = ps.wg_mtu !== null && ps.wg_mtu !== undefined ? String(ps.wg_mtu) : '1420'
  draft.wg_addresses = (ps.wg_addresses ?? []).join(', ')
  draft.wg_reserved = ps.wg_reserved && ps.wg_reserved.length > 0 ? ps.wg_reserved.join(',') : ''
  draft.wg_remote_dns = ps.wg_remote_dns ?? ''
  draft.wg_no_kernel_tun = Boolean(ps.wg_no_kernel_tun)
  draft.wg_peers = (ps.wg_peers ?? []).map(p => ({
    _key: nextDraftRowKey(),
    public_key: p.public_key ?? '',
    pre_shared_key: p.pre_shared_key ?? '',
    endpoint: p.endpoint ?? '',
    keep_alive: p.keep_alive !== null && p.keep_alive !== undefined ? String(p.keep_alive) : '',
    allowed_ips: (p.allowed_ips ?? []).join(', '),
    email: p.email ?? '',
  }))

  draft.hy2_udp_idle_timeout_secs = ps.hy2_udp_idle_timeout_secs !== null && ps.hy2_udp_idle_timeout_secs !== undefined
    ? String(ps.hy2_udp_idle_timeout_secs)
    : ''
  draft.hy2_congestion = ps.hy2_congestion ?? ''
  draft.hy2_brutal_up_mbps = ps.hy2_brutal_up_mbps !== null && ps.hy2_brutal_up_mbps !== undefined
    ? String(ps.hy2_brutal_up_mbps)
    : ''
  draft.hy2_brutal_down_mbps = ps.hy2_brutal_down_mbps !== null && ps.hy2_brutal_down_mbps !== undefined
    ? String(ps.hy2_brutal_down_mbps)
    : ''
  draft.hy2_salamander_password = ps.hy2_salamander_password ?? ''
  if (ps.hy2_udphop) {
    draft.hy2_udphop_ports = ps.hy2_udphop.ports ?? ''
    draft.hy2_udphop_interval = ps.hy2_udphop.interval ?? ''
  }
  if (ps.hy2_masquerade) {
    draft.hy2_masq_kind = ps.hy2_masquerade.kind ?? 'none'
    draft.hy2_masq_dir = ps.hy2_masquerade.dir ?? ''
    draft.hy2_masq_url = ps.hy2_masquerade.url ?? ''
    draft.hy2_masq_rewrite_host = Boolean(ps.hy2_masquerade.rewrite_host)
    draft.hy2_masq_status_code = ps.hy2_masquerade.status_code !== null && ps.hy2_masquerade.status_code !== undefined
      ? String(ps.hy2_masquerade.status_code)
      : ''
    draft.hy2_masq_content = ps.hy2_masquerade.content ?? ''
  }

  draft.accounts = (ps.accounts ?? []).map(a => ({
    _key: nextDraftRowKey(),
    user: a.user ?? '',
    pass: a.pass ?? '',
  }))
  draft.http_allow_transparent = Boolean(ps.http_allow_transparent)
  draft.mixed_auth = ps.mixed_auth ?? 'noauth'
  draft.mixed_udp = ps.mixed_udp !== false
  draft.mixed_ip = ps.mixed_ip ?? ''
  draft.user_level = ps.user_level !== null && ps.user_level !== undefined ? String(ps.user_level) : ''

  draft.tunnel_follow_redirect = Boolean(ps.tunnel_follow_redirect)
  draft.tunnel_port_map = Object.entries(ps.tunnel_port_map ?? {}).map(([key, value]) => ({
    _key: nextDraftRowKey(),
    key,
    value,
  }))

  draft.masque_addresses = (ps.masque_addresses ?? []).join(', ')
  draft.masque_mtu = ps.masque_mtu !== null && ps.masque_mtu !== undefined ? String(ps.masque_mtu) : ''

  draft.tun_mtu = ps.tun_mtu !== null && ps.tun_mtu !== undefined ? String(ps.tun_mtu) : ''
  draft.tun_dns = (ps.tun_dns ?? []).join(', ')
  draft.tun_auto_system_routing = (ps.tun_auto_system_routing ?? []).join(', ')
  draft.tun_auto_outbounds_interface = ps.tun_auto_outbounds_interface ?? ''

  draft.tuic_congestion_control = ps.tuic_congestion_control ?? 'bbr'
  draft.tuic_zero_rtt_handshake = Boolean(ps.tuic_zero_rtt_handshake)
  draft.tuic_alpn = (ps.tuic_alpn ?? []).join(', ')

  draft.awg_mtu = ps.awg_mtu !== null && ps.awg_mtu !== undefined ? String(ps.awg_mtu) : ''
  draft.awg_subnet = ps.awg_subnet ?? ''
  draft.awg_jc = ps.awg_jc !== null && ps.awg_jc !== undefined ? String(ps.awg_jc) : ''
  draft.awg_jmin = ps.awg_jmin !== null && ps.awg_jmin !== undefined ? String(ps.awg_jmin) : ''
  draft.awg_jmax = ps.awg_jmax !== null && ps.awg_jmax !== undefined ? String(ps.awg_jmax) : ''
  draft.awg_s1 = ps.awg_s1 !== null && ps.awg_s1 !== undefined ? String(ps.awg_s1) : ''
  draft.awg_s2 = ps.awg_s2 !== null && ps.awg_s2 !== undefined ? String(ps.awg_s2) : ''
  draft.awg_h1 = ps.awg_h1 !== null && ps.awg_h1 !== undefined ? String(ps.awg_h1) : ''
  draft.awg_h2 = ps.awg_h2 !== null && ps.awg_h2 !== undefined ? String(ps.awg_h2) : ''
  draft.awg_h3 = ps.awg_h3 !== null && ps.awg_h3 !== undefined ? String(ps.awg_h3) : ''
  draft.awg_h4 = ps.awg_h4 !== null && ps.awg_h4 !== undefined ? String(ps.awg_h4) : ''

  draft.mtproto_fake_tls_domain = ps.mtproto_fake_tls_domain ?? ''
  draft.mtproto_max_connections = ps.mtproto_max_connections !== null && ps.mtproto_max_connections !== undefined
    ? String(ps.mtproto_max_connections)
    : ''
  draft.mtproto_accept_proxy_protocol = Boolean(ps.mtproto_accept_proxy_protocol)

  return draft
}

export function hydrateTransportDraft(ib: Inbound): InboundTransportDraft {
  const draft = createDefaultTransportDraft()
  const ts = ib.transport_settings
  if (!ts) return draft

  draft.accept_proxy_protocol = Boolean(ts.accept_proxy_protocol)
  draft.host = ts.host ?? ''
  draft.headers = formatKeyValueLines(ts.headers)

  if (ts.raw_http_header) {
    draft.raw_http_enabled = Boolean(ts.raw_http_header.enabled)
    draft.raw_http_version = ts.raw_http_header.version ?? ''
    draft.raw_http_method = ts.raw_http_header.method ?? ''
    draft.raw_http_paths = (ts.raw_http_header.paths ?? []).join(', ')
    draft.raw_http_headers = formatHeaderArrayLines(ts.raw_http_header.headers)
    draft.raw_http_response_version = ts.raw_http_header.response_version ?? ''
    draft.raw_http_response_status = ts.raw_http_header.response_status ?? ''
    draft.raw_http_response_reason = ts.raw_http_header.response_reason ?? ''
    draft.raw_http_response_headers = formatHeaderArrayLines(ts.raw_http_header.response_headers)
  }

  draft.x_padding_bytes = ts.x_padding_bytes ?? ''
  draft.no_grpc_header = Boolean(ts.no_grpc_header)
  draft.no_sse_header = Boolean(ts.no_sse_header)
  draft.sc_max_each_post_bytes = ts.sc_max_each_post_bytes ?? ''
  draft.sc_min_posts_interval_ms = ts.sc_min_posts_interval_ms ?? ''
  draft.sc_max_buffered_posts = ts.sc_max_buffered_posts !== null && ts.sc_max_buffered_posts !== undefined
    ? String(ts.sc_max_buffered_posts)
    : ''
  draft.sc_stream_up_server_secs = ts.sc_stream_up_server_secs ?? ''
  draft.server_max_header_bytes = ts.server_max_header_bytes !== null && ts.server_max_header_bytes !== undefined
    ? String(ts.server_max_header_bytes)
    : ''
  if (ts.xmux) {
    draft.xmux_max_concurrency = ts.xmux.max_concurrency ?? ''
    draft.xmux_max_connections = ts.xmux.max_connections ?? ''
    draft.xmux_c_max_reuse_times = ts.xmux.c_max_reuse_times ?? ''
    draft.xmux_h_max_request_times = ts.xmux.h_max_request_times ?? ''
    draft.xmux_h_max_reusable_secs = ts.xmux.h_max_reusable_secs ?? ''
    draft.xmux_h_keep_alive_period = ts.xmux.h_keep_alive_period !== null && ts.xmux.h_keep_alive_period !== undefined
      ? String(ts.xmux.h_keep_alive_period)
      : ''
  }

  draft.ws_heartbeat_period = ts.ws_heartbeat_period !== null && ts.ws_heartbeat_period !== undefined
    ? String(ts.ws_heartbeat_period)
    : ''

  draft.grpc_service_name = ts.grpc_service_name ?? ''
  draft.grpc_authority = ts.grpc_authority ?? ''
  draft.grpc_multi_mode = Boolean(ts.grpc_multi_mode)
  draft.grpc_idle_timeout = ts.grpc_idle_timeout !== null && ts.grpc_idle_timeout !== undefined
    ? String(ts.grpc_idle_timeout)
    : ''
  draft.grpc_health_check_timeout = ts.grpc_health_check_timeout !== null && ts.grpc_health_check_timeout !== undefined
    ? String(ts.grpc_health_check_timeout)
    : ''
  draft.grpc_permit_without_stream = Boolean(ts.grpc_permit_without_stream)
  draft.grpc_initial_windows_size = ts.grpc_initial_windows_size !== null && ts.grpc_initial_windows_size !== undefined
    ? String(ts.grpc_initial_windows_size)
    : ''

  draft.kcp_mtu = ts.kcp_mtu !== null && ts.kcp_mtu !== undefined ? String(ts.kcp_mtu) : ''
  draft.kcp_tti = ts.kcp_tti !== null && ts.kcp_tti !== undefined ? String(ts.kcp_tti) : ''
  draft.kcp_uplink_capacity = ts.kcp_uplink_capacity !== null && ts.kcp_uplink_capacity !== undefined
    ? String(ts.kcp_uplink_capacity)
    : ''
  draft.kcp_downlink_capacity = ts.kcp_downlink_capacity !== null && ts.kcp_downlink_capacity !== undefined
    ? String(ts.kcp_downlink_capacity)
    : ''
  draft.kcp_cwnd_multiplier = ts.kcp_cwnd_multiplier !== null && ts.kcp_cwnd_multiplier !== undefined
    ? String(ts.kcp_cwnd_multiplier)
    : ''
  draft.kcp_max_sending_window = ts.kcp_max_sending_window !== null && ts.kcp_max_sending_window !== undefined
    ? String(ts.kcp_max_sending_window)
    : ''
  draft.kcp_header_type = ts.kcp_header_type ?? ''
  draft.kcp_seed = ts.kcp_seed ?? ''

  if (ts.sockopt) {
    const s = ts.sockopt
    draft.sockopt = {
      mark: s.mark !== null && s.mark !== undefined ? String(s.mark) : '',
      tcp_fast_open: Boolean(s.tcp_fast_open),
      tproxy: s.tproxy ?? '',
      accept_proxy_protocol: Boolean(s.accept_proxy_protocol),
      domain_strategy: s.domain_strategy ?? '',
      dialer_proxy: s.dialer_proxy ?? '',
      tcp_keep_alive_interval: s.tcp_keep_alive_interval !== null && s.tcp_keep_alive_interval !== undefined
        ? String(s.tcp_keep_alive_interval)
        : '',
      tcp_keep_alive_idle: s.tcp_keep_alive_idle !== null && s.tcp_keep_alive_idle !== undefined
        ? String(s.tcp_keep_alive_idle)
        : '',
      tcp_congestion: s.tcp_congestion ?? '',
      tcp_window_clamp: s.tcp_window_clamp !== null && s.tcp_window_clamp !== undefined
        ? String(s.tcp_window_clamp)
        : '',
      tcp_max_seg: s.tcp_max_seg !== null && s.tcp_max_seg !== undefined ? String(s.tcp_max_seg) : '',
      tcp_user_timeout: s.tcp_user_timeout !== null && s.tcp_user_timeout !== undefined
        ? String(s.tcp_user_timeout)
        : '',
      tcp_mptcp: Boolean(s.tcp_mptcp),
      v6only: Boolean(s.v6only),
      penetrate: Boolean(s.penetrate),
      interface: s.interface ?? '',
      trusted_x_forwarded_for: (s.trusted_x_forwarded_for ?? []).join(', '),
    }
  }

  return draft
}

export function hydrateSecurityDraft(ib: Inbound): InboundSecurityDraft {
  const draft = createDefaultSecurityDraft()
  const ss = ib.security_settings
  if (!ss) return draft

  draft.tls_server_name = ss.tls_server_name ?? ''
  draft.tls_alpn = [...(ss.tls_alpn ?? [])]
  draft.tls_min_version = ss.tls_min_version ?? ''
  draft.tls_max_version = ss.tls_max_version ?? ''
  draft.tls_cipher_suites = ss.tls_cipher_suites ?? ''
  draft.tls_curve_preferences = [...(ss.tls_curve_preferences ?? [])]
  draft.tls_reject_unknown_sni = Boolean(ss.tls_reject_unknown_sni)
  draft.tls_enable_session_resumption = Boolean(ss.tls_enable_session_resumption)
  draft.tls_ech_server_keys = ''
  draft.tls_cert_file = ss.tls_cert_file ?? ''
  draft.tls_key_file = ss.tls_key_file ?? ''
  draft.tls_ocsp_stapling = ss.tls_ocsp_stapling !== null && ss.tls_ocsp_stapling !== undefined
    ? String(ss.tls_ocsp_stapling)
    : ''

  draft.reality_show = Boolean(ss.reality_show)
  draft.reality_min_client_ver = ss.reality_min_client_ver ?? ''
  draft.reality_max_client_ver = ss.reality_max_client_ver ?? ''
  draft.reality_max_time_diff = ss.reality_max_time_diff !== null && ss.reality_max_time_diff !== undefined
    ? String(ss.reality_max_time_diff)
    : ''
  draft.reality_spider_x = ss.reality_spider_x ?? ''

  if (ss.reality_limit_fallback_upload) {
    const u = ss.reality_limit_fallback_upload
    draft.reality_limit_upload_after = u.after_bytes !== null && u.after_bytes !== undefined ? String(u.after_bytes) : ''
    draft.reality_limit_upload_bps = u.bytes_per_sec !== null && u.bytes_per_sec !== undefined ? String(u.bytes_per_sec) : ''
    draft.reality_limit_upload_burst = u.burst_bytes_per_sec !== null && u.burst_bytes_per_sec !== undefined
      ? String(u.burst_bytes_per_sec)
      : ''
  }
  if (ss.reality_limit_fallback_download) {
    const d = ss.reality_limit_fallback_download
    draft.reality_limit_download_after = d.after_bytes !== null && d.after_bytes !== undefined ? String(d.after_bytes) : ''
    draft.reality_limit_download_bps = d.bytes_per_sec !== null && d.bytes_per_sec !== undefined ? String(d.bytes_per_sec) : ''
    draft.reality_limit_download_burst = d.burst_bytes_per_sec !== null && d.burst_bytes_per_sec !== undefined
      ? String(d.burst_bytes_per_sec)
      : ''
  }

  return draft
}

export function hasVlessTestseed(draft: InboundProtocolDraft): boolean {
  return Boolean(
    draft.testseed0.trim()
    || draft.testseed1.trim()
    || draft.testseed2.trim()
    || draft.testseed3.trim(),
  )
}

export function hasAwgObfs(draft: InboundProtocolDraft): boolean {
  return Boolean(
    draft.awg_jc.trim()
    || draft.awg_jmin.trim()
    || draft.awg_jmax.trim()
    || draft.awg_s1.trim()
    || draft.awg_s2.trim()
    || draft.awg_h1.trim()
    || draft.awg_h2.trim()
    || draft.awg_h3.trim()
    || draft.awg_h4.trim(),
  )
}

export function hasRawHttpHeader(draft: InboundTransportDraft): boolean {
  return Boolean(
    draft.raw_http_enabled
    || draft.raw_http_version.trim()
    || draft.raw_http_method.trim()
    || draft.raw_http_paths.trim()
    || draft.raw_http_headers.trim()
    || draft.raw_http_response_version.trim()
    || draft.raw_http_response_status.trim()
    || draft.raw_http_response_reason.trim()
    || draft.raw_http_response_headers.trim(),
  )
}

export function hasXmuxSettings(draft: InboundTransportDraft): boolean {
  return Boolean(
    draft.xmux_max_concurrency.trim()
    || draft.xmux_max_connections.trim()
    || draft.xmux_c_max_reuse_times.trim()
    || draft.xmux_h_max_request_times.trim()
    || draft.xmux_h_max_reusable_secs.trim()
    || draft.xmux_h_keep_alive_period.trim(),
  )
}

export function hasSockoptValues(sockopt: SockoptDraft): boolean {
  return Boolean(
    sockopt.mark.trim()
    || sockopt.tcp_fast_open
    || sockopt.tproxy.trim()
    || sockopt.accept_proxy_protocol
    || sockopt.domain_strategy.trim()
    || sockopt.dialer_proxy.trim()
    || sockopt.tcp_keep_alive_interval.trim()
    || sockopt.tcp_keep_alive_idle.trim()
    || sockopt.tcp_congestion.trim()
    || sockopt.tcp_window_clamp.trim()
    || sockopt.tcp_max_seg.trim()
    || sockopt.tcp_user_timeout.trim()
    || sockopt.tcp_mptcp
    || sockopt.v6only
    || sockopt.penetrate
    || sockopt.interface.trim()
    || sockopt.trusted_x_forwarded_for.trim(),
  )
}

export function hasCustomTlsCert(draft: InboundSecurityDraft): boolean {
  return Boolean(
    draft.tls_cert_file.trim()
    || draft.tls_key_file.trim()
    || draft.tls_ocsp_stapling.trim(),
  )
}

export function hasRealityLimits(draft: InboundSecurityDraft): boolean {
  return Boolean(
    draft.reality_limit_upload_after.trim()
    || draft.reality_limit_upload_bps.trim()
    || draft.reality_limit_upload_burst.trim()
    || draft.reality_limit_download_after.trim()
    || draft.reality_limit_download_bps.trim()
    || draft.reality_limit_download_burst.trim(),
  )
}

function emptyProtocolSettings(): InboundProtocolSettings {
  return {
    accounts: [],
    awg_h1: null,
    awg_h2: null,
    awg_h3: null,
    awg_h4: null,
    awg_jc: null,
    awg_jmax: null,
    awg_jmin: null,
    awg_mtu: null,
    awg_s1: null,
    awg_s2: null,
    awg_subnet: null,
    default_level: null,
    fallbacks: [],
    http_allow_transparent: null,
    hy2_brutal_down_mbps: null,
    hy2_brutal_up_mbps: null,
    hy2_congestion: null,
    hy2_masquerade: null,
    hy2_salamander_password: null,
    hy2_udp_idle_timeout_secs: null,
    hy2_udphop: null,
    masque_addresses: [],
    masque_mtu: null,
    mixed_auth: null,
    mixed_ip: null,
    mixed_udp: null,
    mtproto_accept_proxy_protocol: null,
    mtproto_fake_tls_domain: null,
    mtproto_max_connections: null,
    ss_method: null,
    ss_network: null,
    testseed: null,
    tuic_alpn: [],
    tuic_congestion_control: null,
    tuic_zero_rtt_handshake: null,
    tun_auto_outbounds_interface: null,
    tun_auto_system_routing: [],
    tun_dns: [],
    tun_mtu: null,
    tunnel_follow_redirect: null,
    tunnel_port_map: {},
    user_level: null,
    wg_addresses: [],
    wg_mtu: null,
    wg_no_kernel_tun: null,
    wg_peers: [],
    wg_remote_dns: null,
    wg_reserved: null,
  }
}

export function buildProtocolSettings(
  protocol: Protocol,
  draft: InboundProtocolDraft,
  opts: { vlessEncryption: boolean; isVisionFlow: boolean },
): InboundProtocolSettings | null {
  const out = emptyProtocolSettings()
  let hasAny = false

  const buildFallbacks = (): InboundFallback[] =>
    draft.fallbacks
      .filter(f => f.dest.trim().length > 0)
      .map(f => ({
        name: f.name.trim() || null,
        alpn: f.alpn.trim() || null,
        path: f.path.trim() || null,
        dest: f.dest.trim(),
        xver: parseOptInt(f.xver),
      }))

  const buildAccounts = (): ProxyAccountCred[] =>
    draft.accounts
      .filter(a => a.user.trim().length > 0)
      .map(a => ({ user: a.user.trim(), pass: a.pass }))

  if (protocol === 'vless') {
    if (opts.isVisionFlow) {
      const seeds = [draft.testseed0, draft.testseed1, draft.testseed2, draft.testseed3].map(parseOptInt)
      if (seeds.every(v => v !== null)) {
        out.testseed = seeds as number[]
        hasAny = true
      }
    }
    if (!opts.vlessEncryption) {
      const fbs = buildFallbacks()
      if (fbs.length > 0) {
        out.fallbacks = fbs
        hasAny = true
      }
    }
  } else if (protocol === 'vmess') {
    const lvl = parseOptInt(draft.default_level)
    if (lvl !== null) {
      out.default_level = lvl
      hasAny = true
    }
  } else if (protocol === 'trojan') {
    const fbs = buildFallbacks()
    if (fbs.length > 0) {
      out.fallbacks = fbs
      hasAny = true
    }
  } else if (protocol === 'shadowsocks' || protocol === 'shadowsocks-2022') {
    if (draft.ss_method.trim()) {
      out.ss_method = draft.ss_method.trim()
      hasAny = true
    }
    if (draft.ss_network && draft.ss_network !== 'both') {
      out.ss_network = draft.ss_network
      hasAny = true
    } else if (draft.ss_network === 'both') {
      out.ss_network = 'both'
      hasAny = true
    }
  } else if (protocol === 'wireguard') {
    const mtu = parseOptInt(draft.wg_mtu)
    if (mtu !== null) {
      out.wg_mtu = mtu
      hasAny = true
    }
    const addrs = splitList(draft.wg_addresses)
    if (addrs.length > 0) {
      out.wg_addresses = addrs
      hasAny = true
    }
    const reservedParts = splitList(draft.wg_reserved).map(s => Number.parseInt(s, 10))
    if (reservedParts.length === 3 && reservedParts.every(n => Number.isFinite(n) && n >= 0 && n <= 255)) {
      out.wg_reserved = reservedParts
      hasAny = true
    }
    if (draft.wg_remote_dns.trim()) {
      out.wg_remote_dns = draft.wg_remote_dns.trim()
      hasAny = true
    }
    if (draft.wg_no_kernel_tun) {
      out.wg_no_kernel_tun = true
      hasAny = true
    }
    const peers: WireguardPeer[] = draft.wg_peers
      .filter(p => p.public_key.trim().length > 0)
      .map(p => ({
        public_key: p.public_key.trim(),
        pre_shared_key: p.pre_shared_key.trim() || null,
        endpoint: p.endpoint.trim() || null,
        keep_alive: parseOptInt(p.keep_alive),
        allowed_ips: splitList(p.allowed_ips),
        email: p.email.trim() || null,
      }))
    if (peers.length > 0) {
      out.wg_peers = peers
      hasAny = true
    }
  } else if (protocol === 'hysteria2') {
    const idle = parseOptInt(draft.hy2_udp_idle_timeout_secs)
    if (idle !== null) {
      out.hy2_udp_idle_timeout_secs = idle
      hasAny = true
    }
    if (draft.hy2_congestion) {
      out.hy2_congestion = draft.hy2_congestion
      hasAny = true
    }
    const up = parseOptInt(draft.hy2_brutal_up_mbps)
    if (up !== null) {
      out.hy2_brutal_up_mbps = up
      hasAny = true
    }
    const down = parseOptInt(draft.hy2_brutal_down_mbps)
    if (down !== null) {
      out.hy2_brutal_down_mbps = down
      hasAny = true
    }
    if (draft.hy2_salamander_password.trim()) {
      out.hy2_salamander_password = draft.hy2_salamander_password.trim()
      hasAny = true
    }
    if (draft.hy2_udphop_ports.trim()) {
      out.hy2_udphop = {
        ports: draft.hy2_udphop_ports.trim(),
        interval: draft.hy2_udphop_interval.trim() || null,
      }
      hasAny = true
    }
    if (draft.hy2_masq_kind !== 'none') {
      out.hy2_masquerade = {
        kind: draft.hy2_masq_kind,
        dir: draft.hy2_masq_kind === 'file' ? (draft.hy2_masq_dir.trim() || null) : null,
        url: draft.hy2_masq_kind === 'proxy' ? (draft.hy2_masq_url.trim() || null) : null,
        rewrite_host: draft.hy2_masq_kind === 'proxy' ? draft.hy2_masq_rewrite_host : null,
        status_code: draft.hy2_masq_kind === 'string' ? parseOptInt(draft.hy2_masq_status_code) : null,
        content: draft.hy2_masq_kind === 'string' ? (draft.hy2_masq_content || null) : null,
        headers: {},
      }
      hasAny = true
    }
  } else if (protocol === 'http') {
    const accs = buildAccounts()
    if (accs.length > 0) {
      out.accounts = accs
      hasAny = true
    }
    if (draft.http_allow_transparent) {
      out.http_allow_transparent = true
      hasAny = true
    }
    const lvl = parseOptInt(draft.user_level)
    if (lvl !== null) {
      out.user_level = lvl
      hasAny = true
    }
  } else if (protocol === 'mixed') {
    out.mixed_auth = draft.mixed_auth
    hasAny = true
    if (draft.mixed_auth === 'password') {
      const accs = buildAccounts()
      if (accs.length > 0) {
        out.accounts = accs
      }
    }
    out.mixed_udp = draft.mixed_udp
    if (draft.mixed_ip.trim()) {
      out.mixed_ip = draft.mixed_ip.trim()
    }
    const lvl = parseOptInt(draft.user_level)
    if (lvl !== null) {
      out.user_level = lvl
    }
  } else if (protocol === 'tunnel') {
    if (draft.tunnel_follow_redirect) {
      out.tunnel_follow_redirect = true
      hasAny = true
    }
    const portMap: Record<string, string> = {}
    for (const pair of draft.tunnel_port_map) {
      const k = pair.key.trim()
      const v = pair.value.trim()
      if (k && v) portMap[k] = v
    }
    if (Object.keys(portMap).length > 0) {
      out.tunnel_port_map = portMap
      hasAny = true
    }
    const lvl = parseOptInt(draft.user_level)
    if (lvl !== null) {
      out.user_level = lvl
      hasAny = true
    }
  } else if (protocol === 'masque') {
    const addrs = splitList(draft.masque_addresses)
    if (addrs.length > 0) {
      out.masque_addresses = addrs
      hasAny = true
    }
    const mtu = parseOptInt(draft.masque_mtu)
    if (mtu !== null) {
      out.masque_mtu = mtu
      hasAny = true
    }
  } else if (protocol === 'tun') {
    const mtu = parseOptInt(draft.tun_mtu)
    if (mtu !== null) {
      out.tun_mtu = mtu
      hasAny = true
    }
    const dns = splitList(draft.tun_dns)
    if (dns.length > 0) {
      out.tun_dns = dns
      hasAny = true
    }
    const routing = splitList(draft.tun_auto_system_routing)
    if (routing.length > 0) {
      out.tun_auto_system_routing = routing
      hasAny = true
    }
    if (draft.tun_auto_outbounds_interface.trim()) {
      out.tun_auto_outbounds_interface = draft.tun_auto_outbounds_interface.trim()
      hasAny = true
    }
    const lvl = parseOptInt(draft.user_level)
    if (lvl !== null) {
      out.user_level = lvl
      hasAny = true
    }
  } else if (protocol === 'tuic') {
    if (draft.tuic_congestion_control.trim()) {
      out.tuic_congestion_control = draft.tuic_congestion_control.trim()
      hasAny = true
    }
    if (draft.tuic_zero_rtt_handshake) {
      out.tuic_zero_rtt_handshake = true
      hasAny = true
    }
    const alpn = splitList(draft.tuic_alpn)
    if (alpn.length > 0) {
      out.tuic_alpn = alpn
      hasAny = true
    }
  } else if (protocol === 'amneziawg') {
    const mtu = parseOptInt(draft.awg_mtu)
    if (mtu !== null) { out.awg_mtu = mtu; hasAny = true }
    if (draft.awg_subnet.trim()) { out.awg_subnet = draft.awg_subnet.trim(); hasAny = true }
    const jc = parseOptInt(draft.awg_jc)
    if (jc !== null) { out.awg_jc = jc; hasAny = true }
    const jmin = parseOptInt(draft.awg_jmin)
    if (jmin !== null) { out.awg_jmin = jmin; hasAny = true }
    const jmax = parseOptInt(draft.awg_jmax)
    if (jmax !== null) { out.awg_jmax = jmax; hasAny = true }
    const s1 = parseOptInt(draft.awg_s1)
    if (s1 !== null) { out.awg_s1 = s1; hasAny = true }
    const s2 = parseOptInt(draft.awg_s2)
    if (s2 !== null) { out.awg_s2 = s2; hasAny = true }
    const h1 = parseOptInt(draft.awg_h1)
    if (h1 !== null) { out.awg_h1 = h1; hasAny = true }
    const h2 = parseOptInt(draft.awg_h2)
    if (h2 !== null) { out.awg_h2 = h2; hasAny = true }
    const h3 = parseOptInt(draft.awg_h3)
    if (h3 !== null) { out.awg_h3 = h3; hasAny = true }
    const h4 = parseOptInt(draft.awg_h4)
    if (h4 !== null) { out.awg_h4 = h4; hasAny = true }
  } else if (protocol === 'mtproto') {
    if (draft.mtproto_fake_tls_domain.trim()) {
      out.mtproto_fake_tls_domain = draft.mtproto_fake_tls_domain.trim()
      hasAny = true
    }
    const maxConn = parseOptInt(draft.mtproto_max_connections)
    if (maxConn !== null) {
      out.mtproto_max_connections = maxConn
      hasAny = true
    }
    if (draft.mtproto_accept_proxy_protocol) {
      out.mtproto_accept_proxy_protocol = true
      hasAny = true
    }
  }

  return hasAny ? out : null
}

function buildSockoptSettings(draft: SockoptDraft): SockoptSettings | null {
  const mark = parseOptInt(draft.mark)
  const keepAliveInterval = parseOptInt(draft.tcp_keep_alive_interval)
  const keepAliveIdle = parseOptInt(draft.tcp_keep_alive_idle)
  const windowClamp = parseOptInt(draft.tcp_window_clamp)
  const maxSeg = parseOptInt(draft.tcp_max_seg)
  const userTimeout = parseOptInt(draft.tcp_user_timeout)
  const trustedXff = splitList(draft.trusted_x_forwarded_for)

  const hasAny = mark !== null
    || draft.tcp_fast_open
    || draft.tproxy.trim().length > 0
    || draft.accept_proxy_protocol
    || draft.domain_strategy.trim().length > 0
    || draft.dialer_proxy.trim().length > 0
    || keepAliveInterval !== null
    || keepAliveIdle !== null
    || draft.tcp_congestion.trim().length > 0
    || windowClamp !== null
    || maxSeg !== null
    || userTimeout !== null
    || draft.tcp_mptcp
    || draft.v6only
    || draft.penetrate
    || draft.interface.trim().length > 0
    || trustedXff.length > 0

  if (!hasAny) return null
  return {
    mark,
    tcp_fast_open: draft.tcp_fast_open ? true : null,
    tproxy: draft.tproxy.trim() || null,
    accept_proxy_protocol: draft.accept_proxy_protocol ? true : null,
    domain_strategy: draft.domain_strategy.trim() || null,
    dialer_proxy: draft.dialer_proxy.trim() || null,
    tcp_keep_alive_interval: keepAliveInterval,
    tcp_keep_alive_idle: keepAliveIdle,
    tcp_congestion: draft.tcp_congestion.trim() || null,
    tcp_window_clamp: windowClamp,
    tcp_max_seg: maxSeg,
    tcp_user_timeout: userTimeout,
    tcp_mptcp: draft.tcp_mptcp ? true : null,
    v6only: draft.v6only ? true : null,
    penetrate: draft.penetrate ? true : null,
    interface: draft.interface.trim() || null,
    trusted_x_forwarded_for: trustedXff,
  }
}

export function buildTransportSettings(
  transport: CatalogueTransport,
  draft: InboundTransportDraft,
  supportsSockopt: boolean,
): InboundTransportSettings | null {
  const out: InboundTransportSettings = {
    accept_proxy_protocol: null,
    grpc_authority: null,
    grpc_health_check_timeout: null,
    grpc_idle_timeout: null,
    grpc_initial_windows_size: null,
    grpc_multi_mode: null,
    grpc_permit_without_stream: null,
    grpc_service_name: null,
    headers: {},
    host: null,
    kcp_cwnd_multiplier: null,
    kcp_downlink_capacity: null,
    kcp_header_type: null,
    kcp_max_sending_window: null,
    kcp_mtu: null,
    kcp_seed: null,
    kcp_tti: null,
    kcp_uplink_capacity: null,
    no_grpc_header: null,
    no_sse_header: null,
    raw_http_header: null,
    sc_max_buffered_posts: null,
    sc_max_each_post_bytes: null,
    sc_min_posts_interval_ms: null,
    sc_stream_up_server_secs: null,
    server_max_header_bytes: null,
    sockopt: null,
    ws_heartbeat_period: null,
    x_padding_bytes: null,
    xmux: null,
  }
  let hasAny = false

  if (transport === 'raw') {
    if (draft.accept_proxy_protocol) {
      out.accept_proxy_protocol = true
      hasAny = true
    }
    if (draft.raw_http_enabled) {
      const obfs: RawHttpHeaderObfs = {
        enabled: true,
        version: draft.raw_http_version.trim() || null,
        method: draft.raw_http_method.trim() || null,
        paths: splitList(draft.raw_http_paths),
        headers: parseHeaderArrayLines(draft.raw_http_headers),
        response_version: draft.raw_http_response_version.trim() || null,
        response_status: draft.raw_http_response_status.trim() || null,
        response_reason: draft.raw_http_response_reason.trim() || null,
        response_headers: parseHeaderArrayLines(draft.raw_http_response_headers),
      }
      out.raw_http_header = obfs
      hasAny = true
    }
  } else if (transport === 'xhttp') {
    if (draft.host.trim()) { out.host = draft.host.trim(); hasAny = true }
    const hdrs = parseKeyValueLines(draft.headers)
    if (Object.keys(hdrs).length > 0) { out.headers = hdrs; hasAny = true }
    if (draft.x_padding_bytes.trim()) { out.x_padding_bytes = draft.x_padding_bytes.trim(); hasAny = true }
    if (draft.no_grpc_header) { out.no_grpc_header = true; hasAny = true }
    if (draft.no_sse_header) { out.no_sse_header = true; hasAny = true }
    if (draft.sc_max_each_post_bytes.trim()) { out.sc_max_each_post_bytes = draft.sc_max_each_post_bytes.trim(); hasAny = true }
    if (draft.sc_min_posts_interval_ms.trim()) { out.sc_min_posts_interval_ms = draft.sc_min_posts_interval_ms.trim(); hasAny = true }
    const maxBuf = parseOptInt(draft.sc_max_buffered_posts)
    if (maxBuf !== null) { out.sc_max_buffered_posts = maxBuf; hasAny = true }
    if (draft.sc_stream_up_server_secs.trim()) { out.sc_stream_up_server_secs = draft.sc_stream_up_server_secs.trim(); hasAny = true }
    const maxHdr = parseOptInt(draft.server_max_header_bytes)
    if (maxHdr !== null) { out.server_max_header_bytes = maxHdr; hasAny = true }

    const hKeepAlive = parseOptInt(draft.xmux_h_keep_alive_period)
    const hasXmux = Boolean(
      draft.xmux_max_concurrency.trim()
      || draft.xmux_max_connections.trim()
      || draft.xmux_c_max_reuse_times.trim()
      || draft.xmux_h_max_request_times.trim()
      || draft.xmux_h_max_reusable_secs.trim()
      || hKeepAlive !== null,
    )
    if (hasXmux) {
      const xmux: XmuxSettings = {
        max_concurrency: draft.xmux_max_concurrency.trim() || null,
        max_connections: draft.xmux_max_connections.trim() || null,
        c_max_reuse_times: draft.xmux_c_max_reuse_times.trim() || null,
        h_max_request_times: draft.xmux_h_max_request_times.trim() || null,
        h_max_reusable_secs: draft.xmux_h_max_reusable_secs.trim() || null,
        h_keep_alive_period: hKeepAlive,
      }
      out.xmux = xmux
      hasAny = true
    }
  } else if (transport === 'ws') {
    if (draft.host.trim()) { out.host = draft.host.trim(); hasAny = true }
    const hb = parseOptInt(draft.ws_heartbeat_period)
    if (hb !== null) { out.ws_heartbeat_period = hb; hasAny = true }
    if (draft.accept_proxy_protocol) { out.accept_proxy_protocol = true; hasAny = true }
    const hdrs = parseKeyValueLines(draft.headers)
    if (Object.keys(hdrs).length > 0) { out.headers = hdrs; hasAny = true }
  } else if (transport === 'grpc') {
    if (draft.grpc_service_name.trim()) { out.grpc_service_name = draft.grpc_service_name.trim(); hasAny = true }
    if (draft.grpc_authority.trim()) { out.grpc_authority = draft.grpc_authority.trim(); hasAny = true }
    if (draft.grpc_multi_mode) { out.grpc_multi_mode = true; hasAny = true }
    const idle = parseOptInt(draft.grpc_idle_timeout)
    if (idle !== null) { out.grpc_idle_timeout = idle; hasAny = true }
    const hc = parseOptInt(draft.grpc_health_check_timeout)
    if (hc !== null) { out.grpc_health_check_timeout = hc; hasAny = true }
    if (draft.grpc_permit_without_stream) { out.grpc_permit_without_stream = true; hasAny = true }
    const win = parseOptInt(draft.grpc_initial_windows_size)
    if (win !== null) { out.grpc_initial_windows_size = win; hasAny = true }
  } else if (transport === 'httpupgrade') {
    if (draft.host.trim()) { out.host = draft.host.trim(); hasAny = true }
    if (draft.accept_proxy_protocol) { out.accept_proxy_protocol = true; hasAny = true }
    const hdrs = parseKeyValueLines(draft.headers)
    if (Object.keys(hdrs).length > 0) { out.headers = hdrs; hasAny = true }
  } else if (transport === 'mkcp') {
    const mtu = parseOptInt(draft.kcp_mtu)
    if (mtu !== null) { out.kcp_mtu = mtu; hasAny = true }
    const tti = parseOptInt(draft.kcp_tti)
    if (tti !== null) { out.kcp_tti = tti; hasAny = true }
    const up = parseOptInt(draft.kcp_uplink_capacity)
    if (up !== null) { out.kcp_uplink_capacity = up; hasAny = true }
    const down = parseOptInt(draft.kcp_downlink_capacity)
    if (down !== null) { out.kcp_downlink_capacity = down; hasAny = true }
    const cwnd = parseOptInt(draft.kcp_cwnd_multiplier)
    if (cwnd !== null) { out.kcp_cwnd_multiplier = cwnd; hasAny = true }
    const maxWin = parseOptInt(draft.kcp_max_sending_window)
    if (maxWin !== null) { out.kcp_max_sending_window = maxWin; hasAny = true }
    if (draft.kcp_header_type) { out.kcp_header_type = draft.kcp_header_type; hasAny = true }
    if (draft.kcp_seed.trim()) { out.kcp_seed = draft.kcp_seed.trim(); hasAny = true }
  }

  if (supportsSockopt) {
    const sock = buildSockoptSettings(draft.sockopt)
    if (sock) {
      out.sockopt = sock
      hasAny = true
    }
  }

  return hasAny ? out : null
}

function buildRealityLimit(after: string, bps: string, burst: string): RealityLimitFallback | null {
  const afterVal = parseOptInt(after)
  const bpsVal = parseOptInt(bps)
  const burstVal = parseOptInt(burst)
  if (afterVal === null && bpsVal === null && burstVal === null) return null
  return {
    after_bytes: afterVal,
    bytes_per_sec: bpsVal,
    burst_bytes_per_sec: burstVal,
  }
}

export function buildSecuritySettings(
  security: Security,
  draft: InboundSecurityDraft,
): InboundSecuritySettings | null {
  const out: InboundSecuritySettings = {
    reality_limit_fallback_download: null,
    reality_limit_fallback_upload: null,
    reality_max_client_ver: null,
    reality_max_time_diff: null,
    reality_min_client_ver: null,
    reality_show: null,
    reality_spider_x: null,
    tls_alpn: [],
    tls_cert_file: null,
    tls_cipher_suites: null,
    tls_curve_preferences: [],
    tls_enable_session_resumption: null,
    tls_key_file: null,
    tls_max_version: null,
    tls_min_version: null,
    tls_ocsp_stapling: null,
    tls_reject_unknown_sni: null,
    tls_server_name: null,
  }
  let hasAny = false

  if (security === 'tls') {
    if (draft.tls_server_name.trim()) { out.tls_server_name = draft.tls_server_name.trim(); hasAny = true }
    if (draft.tls_alpn.length > 0) { out.tls_alpn = [...draft.tls_alpn]; hasAny = true }
    if (draft.tls_min_version.trim()) { out.tls_min_version = draft.tls_min_version.trim(); hasAny = true }
    if (draft.tls_max_version.trim()) { out.tls_max_version = draft.tls_max_version.trim(); hasAny = true }
    if (draft.tls_cipher_suites.trim()) { out.tls_cipher_suites = draft.tls_cipher_suites.trim(); hasAny = true }
    if (draft.tls_curve_preferences.length > 0) {
      out.tls_curve_preferences = [...draft.tls_curve_preferences]
      hasAny = true
    }
    if (draft.tls_reject_unknown_sni) { out.tls_reject_unknown_sni = true; hasAny = true }
    if (draft.tls_enable_session_resumption) { out.tls_enable_session_resumption = true; hasAny = true }
    if (draft.tls_cert_file.trim()) { out.tls_cert_file = draft.tls_cert_file.trim(); hasAny = true }
    if (draft.tls_key_file.trim()) { out.tls_key_file = draft.tls_key_file.trim(); hasAny = true }
    const ocsp = parseOptInt(draft.tls_ocsp_stapling)
    if (ocsp !== null) { out.tls_ocsp_stapling = ocsp; hasAny = true }
  } else if (security === 'reality') {
    if (draft.reality_show) { out.reality_show = true; hasAny = true }
    if (draft.reality_min_client_ver.trim()) { out.reality_min_client_ver = draft.reality_min_client_ver.trim(); hasAny = true }
    if (draft.reality_max_client_ver.trim()) { out.reality_max_client_ver = draft.reality_max_client_ver.trim(); hasAny = true }
    const maxDiff = parseOptInt(draft.reality_max_time_diff)
    if (maxDiff !== null) { out.reality_max_time_diff = maxDiff; hasAny = true }
    if (draft.reality_spider_x.trim()) { out.reality_spider_x = draft.reality_spider_x.trim(); hasAny = true }

    const upLimit = buildRealityLimit(
      draft.reality_limit_upload_after,
      draft.reality_limit_upload_bps,
      draft.reality_limit_upload_burst,
    )
    if (upLimit) { out.reality_limit_fallback_upload = upLimit; hasAny = true }

    const downLimit = buildRealityLimit(
      draft.reality_limit_download_after,
      draft.reality_limit_download_bps,
      draft.reality_limit_download_burst,
    )
    if (downLimit) { out.reality_limit_fallback_download = downLimit; hasAny = true }
  }

  return hasAny ? out : null
}
