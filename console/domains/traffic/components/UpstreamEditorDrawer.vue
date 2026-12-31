<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkDrawer,
  DkField,
  DkGrid,
  DkSegmentedControl,
  DkSelect,
  DkSwitch,
  DkTabs,
  DkText,
  useToast,
  type DkSegmentOption,
  type DkSelectOption,
  type DkTabItem,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import {
  generateCatalogueKey,
  type CatalogueCommitResponse,
  type CatalogueEdit,
  type EgressProtocol,
  type OutboundSecurity,
  type OutboundTransport,
  type Upstream,
  type UpstreamMultiplex,
  type UpstreamSockopt,
  type UpstreamStreamSettings,
  type UpstreamWireguardSettings,
  type VlessFlow,
  type XhttpMode,
  type XudpProxyUdp443,
} from '../api/trafficApi.ts'
import {
  parseOutboundUri,
  type SingleEgressProtocol,
} from '../composables/parseOutboundUri.ts'
import { isPoolProtocol, protocolUsesTls } from '../composables/useTrafficCatalogue.ts'

const props = defineProps<{
  open: boolean
  editingId: string | null
  initialValue: Upstream | null
  upstreams: Record<string, Upstream>
  hasStoredCredential: boolean
  busy: boolean
  onDryRun: (edits: CatalogueEdit[]) => Promise<CatalogueCommitResponse | null>
  onCommit: (edits: CatalogueEdit[]) => Promise<CatalogueCommitResponse | null>
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
}>()

const { t } = useConsoleI18n()
const toast = useToast()

type SingleProtocol = SingleEgressProtocol
type PoolStrategy = 'round-robin' | 'least-ping'
type CredMode = 'keep' | 'set' | 'clear'
type OutboundTab = 'basic' | 'transport' | 'advanced'

const ALPN_PRESETS = ['h3', 'h2', 'http/1.1'] as const
const FINGERPRINT_PRESETS = [
  'chrome',
  'firefox',
  'safari',
  'ios',
  'android',
  'edge',
  'random',
  'randomized',
] as const
const CONGESTION_PRESETS = ['bbr', 'cubic', 'reno'] as const

const activeTab = ref<OutboundTab>('basic')

const SINGLE_PROTOCOLS: ReadonlyArray<{ value: SingleProtocol; label: string }> = [
  { value: 'socks5', label: 'SOCKS5' },
  { value: 'socks5-tls', label: 'SOCKS5 over TLS' },
  { value: 'https-connect', label: 'HTTPS Connect' },
  { value: 'vless', label: 'VLESS' },
  { value: 'vmess', label: 'VMess' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'shadowsocks', label: 'Shadowsocks' },
  { value: 'shadowsocks-2022', label: 'Shadowsocks 2022' },
  { value: 'hysteria2', label: 'Hysteria 2' },
  { value: 'wireguard', label: 'WireGuard' },
]

const mode = ref<'single' | 'pool'>('single')
const poolStrategy = ref<PoolStrategy>('round-robin')
const name = ref('')
const enabled = ref(true)
const protocol = ref<SingleProtocol>('vless')
const address = ref('')
const port = ref('443')
const serverName = ref('')
const via = ref('')
const members = ref<string[]>([])

const quickImportUri = ref('')
const streamTransport = ref<'' | OutboundTransport>('')
const streamSecurity = ref<'' | OutboundSecurity>('')
const streamPath = ref('')
const streamHost = ref('')
const streamXhttpMode = ref<'' | XhttpMode>('')
const streamFlow = ref<'' | VlessFlow>('')
const streamFingerprint = ref('')
const streamAlpnList = ref<string[]>([])
const streamRealityPublicKey = ref('')
const streamRealityShortId = ref('')
const streamRealitySpiderX = ref('')
const streamRealityMldsa65Verify = ref('')
const streamPinnedCertSha256 = ref('')
const streamVerifyCertByName = ref('')
const hadLegacyAllowInsecure = ref(false)

// Multiplex (VLESS / VMess)
const muxEnabled = ref(false)
const muxConcurrency = ref('')
const muxXudpConcurrency = ref('')
const muxXudpProxyUdp443 = ref<'' | XudpProxyUdp443>('')

// Sockopt
const sockoptTcpFastOpen = ref(false)
const sockoptTcpMptcp = ref(false)
const sockoptMark = ref('')
const sockoptTcpCongestion = ref('')

// WireGuard settings
const wgLocalAddresses = ref('')
const wgPeerPublicKey = ref('')
const wgAllowedIps = ref('')
const wgMtu = ref('')
const wgReserved = ref('')
const wgKeepAlive = ref('')
const wgNoKernelTun = ref(true)

const credMode = ref<CredMode>('set')
const credUuid = ref('')
const credUsername = ref('')
const credPassword = ref('')
const credSecret = ref('')
const credWgSecretKey = ref('')
const credWgPsk = ref('')
const wgGeneratedPublicKey = ref('')
const wgKeygenBusy = ref(false)

const dryRunResult = ref<CatalogueCommitResponse | null>(null)

const isEditing = computed(() => Boolean(props.editingId))
const isWireguard = computed(() => mode.value === 'single' && protocol.value === 'wireguard')
const supportsMultiplex = computed(
  () => mode.value === 'single' && (protocol.value === 'vless' || protocol.value === 'vmess'),
)
const supportsRealityAndXhttp = computed(
  () =>
    mode.value === 'single'
    && (protocol.value === 'vless' || protocol.value === 'vmess' || protocol.value === 'trojan'),
)

const tabs = computed<DkTabItem[]>(() => {
  const items: DkTabItem[] = [
    { id: 'basic', label: t('traffic.egress.drawer.tabBasic'), icon: 'sliders' },
  ]
  if (mode.value === 'single' && !isWireguard.value) {
    items.push({ id: 'transport', label: t('traffic.egress.drawer.tabTransport'), icon: 'shield' })
  }
  if (mode.value === 'single') {
    items.push({ id: 'advanced', label: t('traffic.egress.drawer.tabAdvanced'), icon: 'cpu' })
  }
  return items
})

watch(tabs, (nextTabs) => {
  if (!nextTabs.some(tab => tab.id === activeTab.value)) {
    activeTab.value = 'basic'
  }
})

const usesTls = computed(() => {
  if (mode.value !== 'single' || protocol.value === 'wireguard') return false
  if (streamSecurity.value === 'none') return false
  if (streamSecurity.value === 'tls' || streamSecurity.value === 'reality') return true
  return protocolUsesTls(protocol.value)
})

const showFlowField = computed(() => {
  if (protocol.value !== 'vless') return false
  const isRaw = !streamTransport.value || streamTransport.value === 'raw'
  const isTlsOrReality =
    streamSecurity.value === 'tls'
    || streamSecurity.value === 'reality'
    || (!streamSecurity.value && protocolUsesTls(protocol.value))
  return isRaw && isTlsOrReality
})

const isVisionFlow = computed(() => showFlowField.value && streamFlow.value === 'vision')

const modeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'single', label: t('traffic.egress.drawer.modeSingle') },
  { value: 'pool', label: t('traffic.egress.drawer.modePool') },
])

const poolStrategyOptions = computed<DkSegmentOption[]>(() => [
  { value: 'round-robin', label: t('traffic.egress.drawer.poolStrategyRoundRobin') },
  { value: 'least-ping', label: t('traffic.egress.drawer.poolStrategyLeastPing') },
])

const transportOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = [
    { value: '', label: t('traffic.egress.drawer.streamDefault') },
    { value: 'raw', label: 'RAW (TCP)' },
    { value: 'ws', label: 'WebSocket (ws)' },
    { value: 'grpc', label: 'gRPC' },
  ]
  if (supportsRealityAndXhttp.value) {
    opts.push({ value: 'xhttp', label: 'XHTTP' })
  }
  opts.push({ value: 'httpupgrade', label: 'HTTPUpgrade' })
  return opts
})

const securityOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = [
    { value: '', label: t('traffic.egress.drawer.streamDefault') },
    { value: 'none', label: t('traffic.egress.drawer.securityNone') },
    { value: 'tls', label: 'TLS' },
  ]
  if (supportsRealityAndXhttp.value) {
    opts.push({ value: 'reality', label: 'REALITY' })
  }
  return opts
})

const fingerprintOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = [
    { value: '', label: t('traffic.egress.drawer.streamDefault') },
    ...FINGERPRINT_PRESETS.map(fp => ({ value: fp, label: fp })),
  ]
  const cur = streamFingerprint.value.trim()
  if (cur && !(FINGERPRINT_PRESETS as readonly string[]).includes(cur)) {
    opts.push({ value: cur, label: cur })
  }
  return opts
})

const congestionOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = [
    { value: '', label: t('traffic.egress.drawer.streamDefault') },
    ...CONGESTION_PRESETS.map(alg => ({ value: alg, label: alg })),
  ]
  const cur = sockoptTcpCongestion.value.trim()
  if (cur && !(CONGESTION_PRESETS as readonly string[]).includes(cur)) {
    opts.push({ value: cur, label: cur })
  }
  return opts
})

function toggleAlpn(token: string) {
  if (streamAlpnList.value.includes(token)) {
    streamAlpnList.value = streamAlpnList.value.filter(item => item !== token)
  } else {
    streamAlpnList.value = [...streamAlpnList.value, token]
  }
}

const xhttpModeOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('traffic.egress.drawer.streamDefault') },
  { value: 'auto', label: 'auto' },
  { value: 'packet-up', label: 'packet-up' },
  { value: 'stream-up', label: 'stream-up' },
  { value: 'stream-one', label: 'stream-one' },
])

const flowOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('traffic.egress.drawer.streamDefault') },
  { value: 'none', label: 'none' },
  { value: 'vision', label: 'xtls-rprx-vision (vision)' },
])

const xudpProxyUdp443Options = computed<DkSelectOption[]>(() => [
  { value: '', label: t('traffic.egress.drawer.streamDefault') },
  { value: 'reject', label: 'reject' },
  { value: 'allow', label: 'allow' },
  { value: 'skip', label: 'skip' },
])

const protocolOptions = computed<DkSelectOption[]>(() =>
  SINGLE_PROTOCOLS.map(item => ({ value: item.value, label: item.label })),
)

function storedCredentialKind(
  proto: EgressProtocol,
): 'vless' | 'vmess' | 'password' | 'secret' | 'wireguard' | 'none' {
  if (proto === 'vless') return 'vless'
  if (proto === 'vmess') return 'vmess'
  if (proto === 'wireguard') return 'wireguard'
  if (proto === 'socks5' || proto === 'socks5-tls' || proto === 'https-connect') return 'password'
  if (isPoolProtocol(proto)) return 'none'
  return 'secret'
}

const credCompatibleWithInitial = computed(() => {
  if (!props.initialValue) return false
  return storedCredentialKind(protocol.value) === storedCredentialKind(props.initialValue.protocol)
})

const credModeOptions = computed<DkSegmentOption[]>(() => [
  { value: 'keep', label: t('traffic.egress.drawer.credKeep'), disabled: !credCompatibleWithInitial.value },
  { value: 'set', label: t('traffic.egress.drawer.credUpdate') },
  { value: 'clear', label: t('traffic.egress.drawer.credClear') },
])

const credKind = computed<'uuid' | 'password' | 'secret' | 'wireguard'>(() => {
  if (protocol.value === 'vless' || protocol.value === 'vmess') return 'uuid'
  if (protocol.value === 'wireguard') return 'wireguard'
  if (protocol.value === 'socks5' || protocol.value === 'socks5-tls' || protocol.value === 'https-connect') {
    return 'password'
  }
  return 'secret'
})

const credOptional = computed(() => credKind.value === 'password')

function wouldFormCycle(candidateViaId: string): boolean {
  if (!props.editingId) return false
  let cursor: string | null | undefined = candidateViaId
  const seen = new Set<string>([props.editingId])
  let depth = 0
  while (cursor && depth < 12) {
    if (seen.has(cursor)) return true
    seen.add(cursor)
    cursor = props.upstreams[cursor]?.via ?? null
    depth += 1
  }
  return depth >= 7
}

const viaOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = [
    { value: '', label: t('traffic.egress.drawer.viaNone') },
  ]
  for (const [id, up] of Object.entries(props.upstreams)) {
    if (id === props.editingId) continue
    if (isPoolProtocol(up.protocol)) continue
    if (wouldFormCycle(id)) continue
    opts.push({
      value: id,
      label: `${up.name} (${up.protocol} · ${up.address}:${up.port})`,
    })
  }
  return opts
})

const poolMemberCandidates = computed(() =>
  Object.entries(props.upstreams)
    .filter(([id, up]) => id !== props.editingId && !isPoolProtocol(up.protocol))
    .map(([id, up]) => ({ id, upstream: up })),
)

function resetStreamFields() {
  streamTransport.value = ''
  streamSecurity.value = ''
  streamPath.value = ''
  streamHost.value = ''
  streamXhttpMode.value = ''
  streamFlow.value = ''
  streamFingerprint.value = ''
  streamAlpnList.value = []
  streamRealityPublicKey.value = ''
  streamRealityShortId.value = ''
  streamRealitySpiderX.value = ''
  streamRealityMldsa65Verify.value = ''
  streamPinnedCertSha256.value = ''
  streamVerifyCertByName.value = ''
  hadLegacyAllowInsecure.value = false
  sockoptTcpFastOpen.value = false
  sockoptTcpMptcp.value = false
  sockoptMark.value = ''
  sockoptTcpCongestion.value = ''
}

function resetMultiplexFields() {
  muxEnabled.value = false
  muxConcurrency.value = ''
  muxXudpConcurrency.value = ''
  muxXudpProxyUdp443.value = ''
}

function resetWireguardFields() {
  wgLocalAddresses.value = ''
  wgPeerPublicKey.value = ''
  wgAllowedIps.value = ''
  wgMtu.value = ''
  wgReserved.value = ''
  wgKeepAlive.value = ''
  wgNoKernelTun.value = true
}

function hydrateStreamFields(stream: UpstreamStreamSettings | null | undefined) {
  if (!stream) {
    resetStreamFields()
    return
  }
  streamTransport.value = stream.transport ?? ''
  streamSecurity.value = stream.security ?? ''
  streamPath.value = stream.path ?? ''
  streamHost.value = stream.host ?? ''
  streamXhttpMode.value = stream.xhttp_mode ?? ''
  streamFlow.value = stream.flow ?? ''
  streamFingerprint.value = stream.fingerprint ?? ''
  streamAlpnList.value = [...(stream.alpn ?? [])]
  streamRealityPublicKey.value = stream.reality_public_key ?? ''
  streamRealityShortId.value = stream.reality_short_id ?? ''
  streamRealitySpiderX.value = stream.reality_spider_x ?? ''
  streamRealityMldsa65Verify.value = stream.reality_mldsa65_verify ?? ''
  streamPinnedCertSha256.value = stream.pinned_peer_cert_sha256 ?? ''
  streamVerifyCertByName.value = stream.verify_peer_cert_by_name ?? ''
  hadLegacyAllowInsecure.value = Boolean(stream.allow_insecure)

  const so = stream.sockopt
  sockoptTcpFastOpen.value = Boolean(so?.tcp_fast_open)
  sockoptTcpMptcp.value = Boolean(so?.tcp_mptcp)
  sockoptMark.value = so?.mark != null ? String(so.mark) : ''
  sockoptTcpCongestion.value = so?.tcp_congestion ?? ''
}

function hydrateMultiplexFields(mux: UpstreamMultiplex | null | undefined) {
  if (!mux) {
    resetMultiplexFields()
    return
  }
  muxEnabled.value = Boolean(mux.enabled)
  muxConcurrency.value = mux.concurrency != null ? String(mux.concurrency) : ''
  muxXudpConcurrency.value = mux.xudp_concurrency != null ? String(mux.xudp_concurrency) : ''
  muxXudpProxyUdp443.value = mux.xudp_proxy_udp443 ?? ''
}

function hydrateWireguardFields(wg: UpstreamWireguardSettings | null | undefined) {
  if (!wg) {
    resetWireguardFields()
    return
  }
  wgLocalAddresses.value = (wg.local_addresses ?? []).join(', ')
  wgPeerPublicKey.value = wg.peer_public_key ?? ''
  wgAllowedIps.value = (wg.allowed_ips ?? []).join(', ')
  wgMtu.value = wg.mtu != null ? String(wg.mtu) : ''
  wgReserved.value = wg.reserved && wg.reserved.length > 0 ? wg.reserved.join(', ') : ''
  wgKeepAlive.value = wg.keep_alive != null ? String(wg.keep_alive) : ''
  wgNoKernelTun.value = wg.no_kernel_tun ?? true
}

watch(
  () => [props.open, props.editingId, props.initialValue] as const,
  ([isOpen]) => {
    if (!isOpen) return
    activeTab.value = 'basic'
    dryRunResult.value = null
    quickImportUri.value = ''
    credUuid.value = ''
    credUsername.value = ''
    credPassword.value = ''
    credSecret.value = ''
    credWgSecretKey.value = ''
    credWgPsk.value = ''
    wgGeneratedPublicKey.value = ''

    const init = props.initialValue
    if (init) {
      name.value = init.name
      enabled.value = init.enabled
      if (isPoolProtocol(init.protocol)) {
        mode.value = 'pool'
        poolStrategy.value = init.protocol as PoolStrategy
        protocol.value = 'vless'
        address.value = ''
        port.value = '443'
        serverName.value = ''
        via.value = ''
        members.value = [...(init.members ?? [])]
        credMode.value = 'keep'
        resetStreamFields()
        resetMultiplexFields()
        resetWireguardFields()
      } else {
        mode.value = 'single'
        poolStrategy.value = 'round-robin'
        protocol.value = init.protocol as SingleProtocol
        address.value = init.address
        port.value = String(init.port || (init.protocol === 'wireguard' ? 51820 : 443))
        serverName.value = init.server_name
        via.value = init.via ?? ''
        members.value = []
        credMode.value = props.hasStoredCredential ? 'keep' : 'set'
        hydrateStreamFields(init.stream)
        hydrateMultiplexFields(init.multiplex)
        hydrateWireguardFields(init.wireguard)
        if (isVisionFlow.value && muxEnabled.value) {
          muxConcurrency.value = '-1'
        }
      }
    } else {
      mode.value = 'single'
      poolStrategy.value = 'round-robin'
      name.value = ''
      enabled.value = true
      protocol.value = 'vless'
      address.value = ''
      port.value = '443'
      serverName.value = ''
      via.value = ''
      members.value = []
      credMode.value = 'set'
      resetStreamFields()
      resetMultiplexFields()
      resetWireguardFields()
    }
  },
  { immediate: true },
)

watch(protocol, (nextProto) => {
  if (
    isEditing.value
    && props.initialValue
    && credMode.value === 'keep'
    && storedCredentialKind(nextProto) !== storedCredentialKind(props.initialValue.protocol)
  ) {
    credMode.value = 'set'
  }
  if (!isEditing.value && nextProto === 'wireguard' && port.value === '443') {
    port.value = '51820'
  }
  if (nextProto !== 'vless' && nextProto !== 'vmess' && nextProto !== 'trojan') {
    if (streamTransport.value === 'xhttp') streamTransport.value = ''
    if (streamSecurity.value === 'reality') streamSecurity.value = ''
  }
})

watch(
  [isVisionFlow, muxEnabled],
  ([vision, muxOn]) => {
    if (vision && muxOn) {
      muxConcurrency.value = '-1'
    }
  },
)

watch(
  [
    mode,
    poolStrategy,
    name,
    enabled,
    protocol,
    address,
    port,
    serverName,
    via,
    members,
    credMode,
    credUuid,
    credUsername,
    credPassword,
    credSecret,
    credWgSecretKey,
    credWgPsk,
    streamTransport,
    streamSecurity,
    streamPath,
    streamHost,
    streamXhttpMode,
    streamFlow,
    streamFingerprint,
    streamAlpnList,
    streamRealityPublicKey,
    streamRealityShortId,
    streamRealitySpiderX,
    streamRealityMldsa65Verify,
    streamPinnedCertSha256,
    streamVerifyCertByName,
    muxEnabled,
    muxConcurrency,
    muxXudpConcurrency,
    muxXudpProxyUdp443,
    sockoptTcpFastOpen,
    sockoptTcpMptcp,
    sockoptMark,
    sockoptTcpCongestion,
    wgLocalAddresses,
    wgPeerPublicKey,
    wgAllowedIps,
    wgMtu,
    wgReserved,
    wgKeepAlive,
    wgNoKernelTun,
  ],
  () => {
    dryRunResult.value = null
  },
  { deep: true },
)

function handleQuickImport() {
  const parsed = parseOutboundUri(quickImportUri.value)
  if (!parsed) {
    toast.warning(t('traffic.egress.drawer.quickImportInvalid'))
    return
  }
  protocol.value = parsed.protocol
  address.value = parsed.address
  port.value = String(parsed.port)
  serverName.value = parsed.serverName
  if (parsed.name) {
    name.value = parsed.name
  }
  if (parsed.protocol === 'socks5' || parsed.protocol === 'socks5-tls' || parsed.protocol === 'https-connect') {
    if (parsed.username || parsed.password) {
      credMode.value = 'set'
      credUsername.value = parsed.username ?? ''
      credPassword.value = parsed.password ?? ''
    }
  } else if (parsed.protocol === 'wireguard') {
    if (parsed.credential) {
      credMode.value = 'set'
      credWgSecretKey.value = parsed.credential
    }
    if (parsed.wireguard) {
      wgLocalAddresses.value = parsed.wireguard.local_addresses.join(', ')
      wgPeerPublicKey.value = parsed.wireguard.peer_public_key
      wgAllowedIps.value = parsed.wireguard.allowed_ips.join(', ')
      wgMtu.value = parsed.wireguard.mtu != null ? String(parsed.wireguard.mtu) : ''
      wgReserved.value = parsed.wireguard.reserved ? parsed.wireguard.reserved.join(', ') : ''
      wgKeepAlive.value = parsed.wireguard.keep_alive != null ? String(parsed.wireguard.keep_alive) : ''
      wgNoKernelTun.value = parsed.wireguard.no_kernel_tun
      if (parsed.wireguard.pre_shared_key) {
        credMode.value = 'set'
        credWgPsk.value = parsed.wireguard.pre_shared_key
      }
    }
  } else if (parsed.credential) {
    credMode.value = 'set'
    if (parsed.protocol === 'vless' || parsed.protocol === 'vmess') {
      credUuid.value = parsed.credential
    } else {
      credSecret.value = parsed.credential
    }
  }

  streamTransport.value = parsed.stream.transport
  streamSecurity.value = parsed.stream.security
  streamPath.value = parsed.stream.path
  streamHost.value = parsed.stream.host
  streamXhttpMode.value = parsed.stream.xhttp_mode
  streamFlow.value = parsed.stream.flow
  streamFingerprint.value = parsed.stream.fingerprint
  streamAlpnList.value = parsed.stream.alpn
    .split(',')
    .map(s => s.trim())
    .filter(Boolean)
  streamRealityPublicKey.value = parsed.stream.reality_public_key
  streamRealityShortId.value = parsed.stream.reality_short_id
  streamRealitySpiderX.value = parsed.stream.reality_spider_x
  streamRealityMldsa65Verify.value = parsed.stream.reality_mldsa65_verify
  streamPinnedCertSha256.value = parsed.stream.pinned_peer_cert_sha256
  streamVerifyCertByName.value = parsed.stream.verify_peer_cert_by_name
  hadLegacyAllowInsecure.value = Boolean(parsed.stream.allow_insecure)
  quickImportUri.value = ''
  toast.success(t('traffic.egress.drawer.quickImportSuccess', { protocol: parsed.protocol.toUpperCase() }))
}

function buildSockopt(): UpstreamSockopt | null {
  const tcp_fast_open = sockoptTcpFastOpen.value ? true : null
  const tcp_mptcp = sockoptTcpMptcp.value ? true : null
  const markRaw = sockoptMark.value.trim()
  const markNum = markRaw ? Number.parseInt(markRaw, 10) : Number.NaN
  const mark = markRaw && Number.isFinite(markNum) ? markNum : null
  const tcp_congestion = sockoptTcpCongestion.value.trim() || null

  if (tcp_fast_open === null && tcp_mptcp === null && mark === null && tcp_congestion === null) {
    return null
  }
  return {
    tcp_fast_open,
    tcp_mptcp,
    mark,
    tcp_congestion,
  }
}

function buildStreamSettings(): UpstreamStreamSettings | null {
  const sockopt = buildSockopt()
  if (protocol.value === 'wireguard') {
    if (!sockopt) return null
    return {
      transport: null,
      security: null,
      path: null,
      host: null,
      xhttp_mode: null,
      flow: null,
      fingerprint: null,
      alpn: null,
      reality_public_key: null,
      reality_short_id: null,
      reality_spider_x: null,
      reality_mldsa65_verify: null,
      pinned_peer_cert_sha256: null,
      verify_peer_cert_by_name: null,
      allow_insecure: false,
      sockopt,
    }
  }

  const allowRealityXhttp = supportsRealityAndXhttp.value
  const transport = (streamTransport.value === 'xhttp' && !allowRealityXhttp)
    ? null
    : (streamTransport.value || null)
  const security = (streamSecurity.value === 'reality' && !allowRealityXhttp)
    ? null
    : (streamSecurity.value || null)
  const path = streamPath.value.trim() || null
  const host = streamHost.value.trim() || null
  const xhttp_mode = (allowRealityXhttp && transport === 'xhttp') ? (streamXhttpMode.value || null) : null
  const flow = showFlowField.value ? (streamFlow.value || null) : null
  const fingerprint = security === 'none' ? null : (streamFingerprint.value.trim() || null)
  const alpnList = security === 'none'
    ? []
    : streamAlpnList.value.map(s => s.trim()).filter(Boolean)
  const alpn = alpnList.length > 0 ? alpnList : null
  const reality_public_key = (allowRealityXhttp && security === 'reality') ? (streamRealityPublicKey.value.trim() || null) : null
  const reality_short_id = (allowRealityXhttp && security === 'reality') ? (streamRealityShortId.value.trim() || null) : null
  const reality_spider_x = (allowRealityXhttp && security === 'reality') ? (streamRealitySpiderX.value.trim() || null) : null
  const reality_mldsa65_verify = (allowRealityXhttp && security === 'reality') ? (streamRealityMldsa65Verify.value.trim() || null) : null
  const pinned_peer_cert_sha256 = security === 'none' ? null : (streamPinnedCertSha256.value.trim() || null)
  const verify_peer_cert_by_name = security === 'none' ? null : (streamVerifyCertByName.value.trim() || null)

  const isAllDefault =
    transport === null
    && security === null
    && path === null
    && host === null
    && xhttp_mode === null
    && flow === null
    && fingerprint === null
    && alpn === null
    && reality_public_key === null
    && reality_short_id === null
    && reality_spider_x === null
    && reality_mldsa65_verify === null
    && pinned_peer_cert_sha256 === null
    && verify_peer_cert_by_name === null
    && sockopt === null

  if (isAllDefault) return null

  return {
    transport,
    security,
    path,
    host,
    xhttp_mode,
    flow,
    fingerprint,
    alpn,
    reality_public_key,
    reality_short_id,
    reality_spider_x,
    reality_mldsa65_verify,
    pinned_peer_cert_sha256,
    verify_peer_cert_by_name,
    allow_insecure: false,
    sockopt,
  }
}

function buildMultiplexSettings(): UpstreamMultiplex | null {
  if (!supportsMultiplex.value || !muxEnabled.value) return null
  const concRaw = muxConcurrency.value.trim()
  const concurrency = isVisionFlow.value
    ? -1
    : (concRaw ? Number.parseInt(concRaw, 10) : null)
  const xudpRaw = muxXudpConcurrency.value.trim()
  const xudp_concurrency = xudpRaw ? Number.parseInt(xudpRaw, 10) : null
  const xudp_proxy_udp443 = muxXudpProxyUdp443.value || null
  return {
    enabled: true,
    concurrency: concurrency !== null && Number.isFinite(concurrency) ? concurrency : null,
    xudp_concurrency: xudp_concurrency !== null && Number.isFinite(xudp_concurrency) ? xudp_concurrency : null,
    xudp_proxy_udp443,
  }
}

function parseListInput(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map(s => s.trim())
    .filter(Boolean)
}

function buildWireguardSettings(): { ok: true; value: UpstreamWireguardSettings | null } | { ok: false } {
  if (protocol.value !== 'wireguard') return { ok: true, value: null }

  const local_addresses = parseListInput(wgLocalAddresses.value)
  const peer_public_key = wgPeerPublicKey.value.trim()
  if (local_addresses.length === 0 || !peer_public_key) {
    toast.warning(t('traffic.egress.drawer.errWgRequired'))
    return { ok: false }
  }

  const allowed_ips = parseListInput(wgAllowedIps.value)
  const mtuRaw = wgMtu.value.trim()
  let mtu: number | null = null
  if (mtuRaw) {
    const parsedMtu = Number.parseInt(mtuRaw, 10)
    if (!Number.isFinite(parsedMtu) || parsedMtu < 576 || parsedMtu > 9000) {
      toast.warning(t('traffic.egress.drawer.errWgMtu'))
      return { ok: false }
    }
    mtu = parsedMtu
  }

  const reservedRaw = wgReserved.value.trim()
  let reserved: number[] | null = null
  if (reservedRaw) {
    const parts = reservedRaw.split(',').map(s => Number.parseInt(s.trim(), 10))
    if (parts.length !== 3 || parts.some(n => !Number.isFinite(n) || n < 0 || n > 255)) {
      toast.warning(t('traffic.egress.drawer.errWgReserved'))
      return { ok: false }
    }
    reserved = parts
  }

  const keepAliveRaw = wgKeepAlive.value.trim()
  let keep_alive: number | null = null
  if (keepAliveRaw) {
    const parsedKa = Number.parseInt(keepAliveRaw, 10)
    if (!Number.isFinite(parsedKa) || parsedKa < 0 || parsedKa > 65535) {
      toast.warning(t('traffic.egress.drawer.errWgKeepAlive'))
      return { ok: false }
    }
    keep_alive = parsedKa
  }

  return {
    ok: true,
    value: {
      local_addresses,
      peer_public_key,
      allowed_ips,
      mtu,
      reserved,
      keep_alive,
      no_kernel_tun: wgNoKernelTun.value,
    },
  }
}

function togglePoolMember(id: string, checked: boolean) {
  if (checked) {
    if (!members.value.includes(id)) members.value = [...members.value, id]
  } else {
    members.value = members.value.filter(m => m !== id)
  }
}

function generateSs2022Key() {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  credSecret.value = btoa(binary)
}

function generateRandomUuid() {
  credUuid.value = crypto.randomUUID()
}

async function generateWireguardKeypair() {
  wgKeygenBusy.value = true
  try {
    const res = await generateCatalogueKey({ kind: 'wireguard' })
    if (res.private_key) {
      credWgSecretKey.value = res.private_key
      wgGeneratedPublicKey.value = res.public_key ?? ''
      toast.success(t('traffic.egress.drawer.wgKeygenSuccess'))
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    wgKeygenBusy.value = false
  }
}

function buildEditPayload(): CatalogueEdit | null {
  const trimmedName = name.value.trim()
  if (!trimmedName) {
    toast.warning(t('traffic.egress.drawer.errNameRequired'))
    return null
  }

  if (mode.value === 'pool') {
    if (enabled.value && members.value.length < 2) {
      toast.warning(t('traffic.egress.drawer.errPoolMembers'))
      return null
    }
    return {
      kind: 'upstream',
      id: props.editingId ?? null,
      value: {
        name: trimmedName,
        enabled: enabled.value,
        protocol: poolStrategy.value,
        address: '',
        port: 0,
        server_name: '',
        via: null,
        members: members.value,
      },
      credential: null,
      clear_credential: true,
    }
  }

  const trimmedAddr = address.value.trim()
  const parsedPort = Number.parseInt(port.value, 10)
  if (!trimmedAddr || !Number.isFinite(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
    toast.warning(t('traffic.egress.drawer.errEndpointInvalid'))
    return null
  }

  const trimmedSni = usesTls.value ? serverName.value.trim() : ''
  if (usesTls.value && !trimmedSni) {
    toast.warning(t('traffic.egress.drawer.errSniRequired'))
    return null
  }

  const wgBuilt = buildWireguardSettings()
  if (!wgBuilt.ok) return null

  let credentialPayload: Record<string, unknown> | null = null
  let clearCredential: boolean | null = null

  const effectiveCredMode: CredMode = isEditing.value && props.hasStoredCredential ? credMode.value : 'set'
  if (effectiveCredMode === 'clear') {
    clearCredential = true
  } else if (effectiveCredMode === 'set') {
    if (credKind.value === 'uuid') {
      const idVal = credUuid.value.trim()
      if (idVal) {
        credentialPayload = { kind: protocol.value, id: idVal }
      } else if (enabled.value) {
        toast.warning(t('traffic.egress.drawer.errCredentialRequired'))
        return null
      }
    } else if (credKind.value === 'password') {
      const u = credUsername.value.trim()
      const p = credPassword.value
      if (u || p) {
        if (!u || !p) {
          toast.warning(t('traffic.egress.drawer.errPasswordPair'))
          return null
        }
        credentialPayload = { kind: 'password', username: u, password: p }
      }
    } else if (credKind.value === 'wireguard') {
      const sk = credWgSecretKey.value.trim()
      const psk = credWgPsk.value.trim()
      if (sk) {
        credentialPayload = psk
          ? { kind: 'wireguard', secret_key: sk, pre_shared_key: psk }
          : { kind: 'wireguard', secret_key: sk }
      } else if (enabled.value) {
        toast.warning(t('traffic.egress.drawer.errCredentialRequired'))
        return null
      }
    } else {
      const sec = credSecret.value.trim()
      if (sec) {
        credentialPayload = { kind: 'secret', secret: sec }
      } else if (enabled.value) {
        toast.warning(t('traffic.egress.drawer.errCredentialRequired'))
        return null
      }
    }
  }

  const builtStream = buildStreamSettings()
  const builtMux = buildMultiplexSettings()
  const upstreamValue: Upstream = {
    name: trimmedName,
    enabled: enabled.value,
    protocol: protocol.value,
    address: trimmedAddr,
    port: parsedPort,
    server_name: trimmedSni,
    via: via.value || null,
    members: [],
  }
  if (builtStream !== null) {
    upstreamValue.stream = builtStream
  } else if (props.initialValue?.stream) {
    upstreamValue.stream = null
  }
  if (builtMux !== null) {
    upstreamValue.multiplex = builtMux
  } else if (props.initialValue?.multiplex) {
    upstreamValue.multiplex = null
  }
  if (wgBuilt.value !== null) {
    upstreamValue.wireguard = wgBuilt.value
  } else if (props.initialValue?.wireguard) {
    upstreamValue.wireguard = null
  }

  return {
    kind: 'upstream',
    id: props.editingId ?? null,
    value: upstreamValue,
    credential: credentialPayload as unknown as Record<string, never> | null,
    clear_credential: clearCredential,
  }
}

async function handleDryRun() {
  const edit = buildEditPayload()
  if (!edit) return
  dryRunResult.value = await props.onDryRun([edit])
}

async function handleCommit() {
  const edit = buildEditPayload()
  if (!edit) return
  const res = await props.onCommit([edit])
  if (res) {
    emit('update:open', false)
  }
}
</script>

<template>
  <DkDrawer
    :open="open"
    :title="isEditing ? t('traffic.egress.drawer.editTitle') : t('traffic.egress.drawer.createTitle')"
    :subtitle="t('traffic.egress.drawer.subtitle')"
    width="lg"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-drawer-form">
      <DkTabs
        v-if="tabs.length > 1"
        :model-value="activeTab"
        :items="tabs"
        :label="t('traffic.egress.drawer.tabsLabel')"
        @update:model-value="v => { activeTab = v as OutboundTab }"
      />

      <!-- TAB 1: BASIC -->
      <div v-show="activeTab === 'basic'" class="nc-tab-pane">
        <div class="nc-drawer-row-between">
          <DkSegmentedControl
            :model-value="mode"
            name="upstream-mode"
            :label="t('traffic.egress.drawer.modeLabel')"
            :options="modeOptions"
            @update:model-value="v => { mode = v as 'single' | 'pool' }"
          />
          <div class="nc-switch-inline">
            <DkText variant="body">{{ t('traffic.common.enabled') }}</DkText>
            <DkSwitch v-model="enabled" :aria-label="t('traffic.common.enabled')" />
          </div>
        </div>

        <DkField
          v-model="name"
          :label="t('traffic.egress.drawer.nameLabel')"
          :placeholder="t('traffic.egress.drawer.namePlaceholder')"
        />

        <!-- SINGLE ENDPOINT MODE -->
        <template v-if="mode === 'single'">
          <!-- QUICK IMPORT URI -->
          <div class="nc-quick-import-box">
            <div class="nc-cred-gen-row">
              <DkField
                v-model="quickImportUri"
                :label="t('traffic.egress.drawer.quickImportLabel')"
                :placeholder="t('traffic.egress.drawer.quickImportPlaceholder')"
                @enter="handleQuickImport"
              />
              <DkButton
                variant="tonal"
                size="sm"
                icon="download"
                :disabled="!quickImportUri.trim()"
                @click="handleQuickImport"
              >
                {{ t('traffic.egress.drawer.quickImportAction') }}
              </DkButton>
            </div>
          </div>

          <DkSelect
            :model-value="protocol"
            :label="t('traffic.egress.drawer.protocolLabel')"
            :options="protocolOptions"
            @update:model-value="v => { protocol = v as SingleProtocol }"
          />

          <DkGrid :cols="2" gap="md">
            <DkField
              v-model="address"
              :label="t('traffic.egress.drawer.addressLabel')"
              placeholder="relay.example.com"
            />
            <DkField
              v-model="port"
              type="number"
              :label="t('traffic.egress.drawer.portLabel')"
              :placeholder="isWireguard ? '51820' : '443'"
            />
          </DkGrid>

          <DkField
            v-if="usesTls"
            v-model="serverName"
            :label="t('traffic.egress.drawer.sniLabel')"
            :placeholder="t('traffic.egress.drawer.sniPlaceholder')"
          />

          <DkSelect
            v-model="via"
            :label="t('traffic.egress.drawer.viaLabel')"
            :options="viaOptions"
          />

          <!-- WIREGUARD SETTINGS SECTION -->
          <div v-if="isWireguard" class="nc-cred-box">
            <div class="nc-cred-box__head">
              <DkText variant="card-title" as="h3">{{ t('traffic.egress.drawer.wgSectionTitle') }}</DkText>
              <DkBadge tone="info" size="sm">WireGuard</DkBadge>
            </div>

            <DkField
              v-model="wgLocalAddresses"
              :label="t('traffic.egress.drawer.wgLocalAddressesLabel')"
              placeholder="172.16.0.2/32, 2606:4700:110::2/128"
            />

            <DkField
              v-model="wgPeerPublicKey"
              :label="t('traffic.egress.drawer.wgPeerPublicKeyLabel')"
              :placeholder="t('traffic.egress.drawer.wgPeerPublicKeyPlaceholder')"
            />

            <DkField
              v-model="wgAllowedIps"
              :label="t('traffic.egress.drawer.wgAllowedIpsLabel')"
              placeholder="0.0.0.0/0, ::/0"
            />

            <DkGrid :cols="3" gap="md">
              <DkField
                v-model="wgMtu"
                type="number"
                :label="t('traffic.egress.drawer.wgMtuLabel')"
                placeholder="1420"
              />
              <DkField
                v-model="wgReserved"
                :label="t('traffic.egress.drawer.wgReservedLabel')"
                placeholder="0, 0, 0"
              />
              <DkField
                v-model="wgKeepAlive"
                type="number"
                :label="t('traffic.egress.drawer.wgKeepAliveLabel')"
                placeholder="25"
              />
            </DkGrid>

            <div class="nc-switch-inline">
              <DkSwitch
                v-model="wgNoKernelTun"
                :aria-label="t('traffic.egress.drawer.wgNoKernelTunLabel')"
              />
              <DkText variant="body">{{ t('traffic.egress.drawer.wgNoKernelTunLabel') }}</DkText>
            </div>
          </div>

          <!-- WRITE-ONLY CREDENTIAL SECTION -->
          <div class="nc-cred-box">
            <div class="nc-cred-box__head">
              <DkText variant="card-title" as="h3">{{ t('traffic.egress.drawer.credSectionTitle') }}</DkText>
              <DkBadge :tone="hasStoredCredential ? 'success' : 'neutral'" size="sm">
                {{ hasStoredCredential ? t('traffic.egress.credConfigured') : t('traffic.egress.credUnconfigured') }}
              </DkBadge>
            </div>
            <DkText variant="caption" tone="muted">
              {{ credOptional ? t('traffic.egress.drawer.credOptionalHint') : t('traffic.egress.drawer.credWriteOnlyHint') }}
            </DkText>

            <DkSegmentedControl
              v-if="isEditing && hasStoredCredential"
              :model-value="credMode"
              name="upstream-cred-mode"
              hide-label
              :label="t('traffic.egress.drawer.credSectionTitle')"
              :options="credModeOptions"
              @update:model-value="v => { credMode = v as CredMode }"
            />

            <template v-if="!isEditing || !hasStoredCredential || credMode === 'set'">
              <div v-if="credKind === 'uuid'" class="nc-cred-gen-row">
                <DkField
                  v-model="credUuid"
                  :label="t('traffic.egress.drawer.credUuidLabel')"
                  placeholder="00000000-0000-4000-8000-000000000000"
                />
                <DkButton variant="tonal" size="sm" icon="sparkles" @click="generateRandomUuid">
                  {{ t('traffic.egress.drawer.generateUuid') }}
                </DkButton>
              </div>

              <DkGrid v-else-if="credKind === 'password'" :cols="2" gap="md">
                <DkField
                  v-model="credUsername"
                  :label="t('traffic.egress.drawer.credUsernameLabel')"
                  :placeholder="t('traffic.egress.drawer.optionalPlaceholder')"
                />
                <DkField
                  v-model="credPassword"
                  type="password"
                  :label="t('traffic.egress.drawer.credPasswordLabel')"
                  :placeholder="t('traffic.egress.drawer.optionalPlaceholder')"
                />
              </DkGrid>

              <div v-else-if="credKind === 'wireguard'" class="nc-wg-cred-stack">
                <div class="nc-cred-gen-row">
                  <DkField
                    v-model="credWgSecretKey"
                    type="password"
                    :label="t('traffic.egress.drawer.credWgSecretKeyLabel')"
                    :placeholder="t('traffic.egress.drawer.credWgSecretKeyPlaceholder')"
                  />
                  <DkButton
                    variant="tonal"
                    size="sm"
                    icon="sparkles"
                    :loading="wgKeygenBusy"
                    @click="generateWireguardKeypair"
                  >
                    {{ t('traffic.egress.drawer.generateWgKey') }}
                  </DkButton>
                </div>
                <DkText v-if="wgGeneratedPublicKey" variant="mono" tone="muted">
                  {{ t('traffic.egress.drawer.wgDerivedPublicKey', { key: wgGeneratedPublicKey }) }}
                </DkText>
                <DkField
                  v-model="credWgPsk"
                  type="password"
                  :label="t('traffic.egress.drawer.credWgPskLabel')"
                  :placeholder="t('traffic.egress.drawer.optionalPlaceholder')"
                />
              </div>

              <div v-else class="nc-cred-gen-row">
                <DkField
                  v-model="credSecret"
                  :type="protocol === 'shadowsocks-2022' ? 'text' : 'password'"
                  :label="protocol === 'shadowsocks-2022' ? t('traffic.egress.drawer.credSs2022Label') : t('traffic.egress.drawer.credSecretLabel')"
                  :placeholder="protocol === 'shadowsocks-2022' ? t('traffic.egress.drawer.credSs2022Placeholder') : t('traffic.egress.drawer.credSecretPlaceholder')"
                />
                <DkButton
                  v-if="protocol === 'shadowsocks-2022'"
                  variant="tonal"
                  size="sm"
                  icon="sparkles"
                  @click="generateSs2022Key"
                >
                  {{ t('traffic.egress.drawer.generateSs2022') }}
                </DkButton>
              </div>
            </template>
          </div>
        </template>

        <!-- LOAD-BALANCE POOL MODE -->
        <template v-else>
          <DkSegmentedControl
            :model-value="poolStrategy"
            name="upstream-pool-strategy"
            :label="t('traffic.egress.drawer.poolStrategyLabel')"
            :options="poolStrategyOptions"
            @update:model-value="v => { poolStrategy = v as PoolStrategy }"
          />
          <DkBanner
            tone="info"
            :title="poolStrategy === 'least-ping' ? t('traffic.egress.drawer.poolLeastPingTitle') : t('traffic.egress.drawer.poolTitle')"
            :description="poolStrategy === 'least-ping' ? t('traffic.egress.drawer.poolLeastPingDesc') : t('traffic.egress.drawer.poolDesc')"
          />
          <div v-if="poolMemberCandidates.length === 0" class="nc-empty-hint">
            <DkText variant="caption" tone="muted">{{ t('traffic.egress.drawer.poolNoCandidates') }}</DkText>
          </div>
          <div v-else class="nc-member-list">
            <label
              v-for="item in poolMemberCandidates"
              :key="item.id"
              class="nc-member-item"
            >
              <DkCheckbox
                :model-value="members.includes(item.id)"
                @update:model-value="v => togglePoolMember(item.id, Boolean(v))"
              />
              <span class="nc-member-item__info">
                <strong>{{ item.upstream.name }}</strong>
                <DkText as="span" variant="mono" tone="muted">
                  {{ item.upstream.protocol }} · {{ item.upstream.address }}:{{ item.upstream.port }}
                </DkText>
              </span>
              <DkBadge :tone="item.upstream.enabled ? 'success' : 'neutral'" size="sm">
                {{ item.upstream.enabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
              </DkBadge>
            </label>
          </div>
        </template>
      </div>

      <!-- TAB 2: TRANSPORT & SECURITY (non-WireGuard single endpoints) -->
      <div v-if="mode === 'single' && !isWireguard" v-show="activeTab === 'transport'" class="nc-tab-pane">
        <DkBanner
          v-if="hadLegacyAllowInsecure"
          tone="info"
          :title="t('traffic.egress.drawer.legacyAllowInsecureTitle')"
          :description="t('traffic.egress.drawer.legacyAllowInsecureDesc')"
        />

        <DkGrid :cols="2" gap="md">
          <DkSelect
            :model-value="streamTransport"
            :label="t('traffic.egress.drawer.streamTransportLabel')"
            :options="transportOptions"
            @update:model-value="v => { streamTransport = v as '' | OutboundTransport }"
          />
          <DkSelect
            :model-value="streamSecurity"
            :label="t('traffic.egress.drawer.streamSecurityLabel')"
            :options="securityOptions"
            @update:model-value="v => { streamSecurity = v as '' | OutboundSecurity }"
          />
        </DkGrid>

        <DkGrid v-if="streamTransport !== 'raw'" :cols="2" gap="md">
          <DkField
            v-model="streamPath"
            :label="t('traffic.egress.drawer.streamPathLabel')"
            placeholder="/ws"
          />
          <DkField
            v-model="streamHost"
            :label="t('traffic.egress.drawer.streamHostLabel')"
            placeholder="cdn.example.com"
          />
        </DkGrid>

        <DkSelect
          v-if="supportsRealityAndXhttp && streamTransport === 'xhttp'"
          :model-value="streamXhttpMode"
          :label="t('traffic.egress.drawer.streamXhttpModeLabel')"
          :options="xhttpModeOptions"
          @update:model-value="v => { streamXhttpMode = v as '' | XhttpMode }"
        />

        <DkSelect
          v-if="showFlowField"
          :model-value="streamFlow"
          :label="t('traffic.egress.drawer.streamFlowLabel')"
          :options="flowOptions"
          @update:model-value="v => { streamFlow = v as '' | VlessFlow }"
        />

        <template v-if="streamSecurity !== 'none'">
          <DkGrid :cols="2" gap="md">
            <DkSelect
              v-model="streamFingerprint"
              :label="t('traffic.egress.drawer.streamFingerprintLabel')"
              :options="fingerprintOptions"
            />
            <div class="nc-alpn-field">
              <DkText variant="caption" tone="muted">{{ t('traffic.egress.drawer.streamAlpnLabel') }}</DkText>
              <div class="nc-alpn-chips">
                <DkButton
                  v-for="alpnOpt in ALPN_PRESETS"
                  :key="alpnOpt"
                  :variant="streamAlpnList.includes(alpnOpt) ? 'tonal' : 'text'"
                  size="sm"
                  :aria-pressed="streamAlpnList.includes(alpnOpt)"
                  @click="toggleAlpn(alpnOpt)"
                >
                  {{ alpnOpt }}
                </DkButton>
              </div>
            </div>
          </DkGrid>

          <template v-if="supportsRealityAndXhttp && streamSecurity === 'reality'">
            <DkGrid :cols="2" gap="md">
              <DkField
                v-model="streamRealityPublicKey"
                :label="t('traffic.egress.drawer.streamRealityPbkLabel')"
                placeholder="REALITY Public Key"
              />
              <DkField
                v-model="streamRealityShortId"
                :label="t('traffic.egress.drawer.streamRealitySidLabel')"
                placeholder="01ab23cd"
              />
            </DkGrid>
            <DkGrid :cols="2" gap="md">
              <DkField
                v-model="streamRealitySpiderX"
                :label="t('traffic.egress.drawer.streamRealitySpxLabel')"
                placeholder="/"
              />
              <DkField
                v-model="streamRealityMldsa65Verify"
                :label="t('traffic.egress.drawer.streamRealityPqvLabel')"
                :placeholder="t('traffic.egress.drawer.streamRealityPqvPlaceholder')"
              />
            </DkGrid>
          </template>

          <DkGrid :cols="2" gap="md">
            <DkField
              v-model="streamPinnedCertSha256"
              :label="t('traffic.egress.drawer.streamPinnedCertLabel')"
              :placeholder="t('traffic.egress.drawer.streamPinnedCertPlaceholder')"
            />
            <DkField
              v-model="streamVerifyCertByName"
              :label="t('traffic.egress.drawer.streamVerifyCertNameLabel')"
              :placeholder="t('traffic.egress.drawer.streamVerifyCertNamePlaceholder')"
            />
          </DkGrid>
        </template>
      </div>

      <!-- TAB 3: ADVANCED (MUX & SOCKOPT) -->
      <div v-if="mode === 'single'" v-show="activeTab === 'advanced'" class="nc-tab-pane">
        <div v-if="supportsMultiplex" class="nc-cred-box">
          <div class="nc-cred-box__head">
            <DkText variant="card-title" as="h3">{{ t('traffic.egress.drawer.muxSectionTitle') }}</DkText>
            <DkSwitch
              v-model="muxEnabled"
              :aria-label="t('traffic.egress.drawer.muxEnabledLabel')"
            />
          </div>
          <DkText variant="caption" tone="muted">
            {{ t('traffic.egress.drawer.muxSectionHint') }}
          </DkText>

          <template v-if="muxEnabled">
            <DkBanner
              v-if="isVisionFlow"
              tone="info"
              :title="t('traffic.egress.drawer.muxVisionLockTitle')"
              :description="t('traffic.egress.drawer.muxVisionLockDesc')"
            />
            <DkGrid :cols="3" gap="md">
              <DkField
                v-model="muxConcurrency"
                type="number"
                :disabled="isVisionFlow"
                :label="t('traffic.egress.drawer.muxConcurrencyLabel')"
                placeholder="8"
              />
              <DkField
                v-model="muxXudpConcurrency"
                type="number"
                :label="t('traffic.egress.drawer.muxXudpConcurrencyLabel')"
                placeholder="16"
              />
              <DkSelect
                :model-value="muxXudpProxyUdp443"
                :label="t('traffic.egress.drawer.muxXudpProxyUdp443Label')"
                :options="xudpProxyUdp443Options"
                @update:model-value="v => { muxXudpProxyUdp443 = v as '' | XudpProxyUdp443 }"
              />
            </DkGrid>
          </template>
        </div>

        <div class="nc-cred-box">
          <div class="nc-cred-box__head">
            <DkText variant="card-title" as="h3">{{ t('traffic.egress.drawer.sockoptSectionTitle') }}</DkText>
          </div>
          <DkText variant="caption" tone="muted">
            {{ t('traffic.egress.drawer.sockoptSectionHint') }}
          </DkText>
          <div class="nc-drawer-row-between">
            <div class="nc-switch-inline">
              <DkSwitch
                v-model="sockoptTcpFastOpen"
                :aria-label="t('traffic.egress.drawer.sockoptTfoLabel')"
              />
              <DkText variant="body">{{ t('traffic.egress.drawer.sockoptTfoLabel') }}</DkText>
            </div>
            <div class="nc-switch-inline">
              <DkSwitch
                v-model="sockoptTcpMptcp"
                :aria-label="t('traffic.egress.drawer.sockoptMptcpLabel')"
              />
              <DkText variant="body">{{ t('traffic.egress.drawer.sockoptMptcpLabel') }}</DkText>
            </div>
          </div>
          <DkGrid :cols="2" gap="md">
            <DkField
              v-model="sockoptMark"
              type="number"
              :label="t('traffic.egress.drawer.sockoptMarkLabel')"
              placeholder="255"
            />
            <DkSelect
              v-model="sockoptTcpCongestion"
              :label="t('traffic.egress.drawer.sockoptCongestionLabel')"
              :options="congestionOptions"
            />
          </DkGrid>
        </div>
      </div>

      <!-- DRY RUN PREVIEW -->
      <div v-if="dryRunResult" class="nc-dry-run-box">
        <DkText variant="caption" tone="muted">{{ t('traffic.common.dryRunImpact') }}</DkText>
        <div class="nc-impact-chips">
          <DkBadge
            v-for="act in dryRunResult.impact_actions"
            :key="act"
            :tone="act === 'noop' || act === 'symlink_flip' ? 'success' : 'warning'"
            size="sm"
          >
            {{ act }}
          </DkBadge>
          <DkBadge v-if="dryRunResult.impact_actions.length === 0" tone="success" size="sm">
            noop
          </DkBadge>
        </div>
      </div>
    </div>

    <template #footer>
      <div class="nc-drawer-footer">
        <DkButton variant="text" :disabled="busy" @click="emit('update:open', false)">
          {{ t('traffic.common.cancel') }}
        </DkButton>
        <div class="nc-drawer-footer__right">
          <DkButton variant="tonal" icon="shield-check" :loading="busy" @click="handleDryRun">
            {{ t('traffic.common.dryRun') }}
          </DkButton>
          <DkButton variant="filled" icon="check" :loading="busy" @click="handleCommit">
            {{ t('traffic.common.saveAndApply') }}
          </DkButton>
        </div>
      </div>
    </template>
  </DkDrawer>
</template>

<style scoped>
.nc-drawer-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.nc-tab-pane {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.nc-alpn-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.nc-alpn-chips {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-drawer-row-between {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
}

.nc-switch-inline {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.nc-cred-box {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid var(--md-sys-color-outline-variant);
}

.nc-wg-cred-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.nc-quick-import-box {
  padding: 10px 12px;
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
  border: 1px dashed var(--md-sys-color-outline-variant);
}

.nc-stream-box {
  display: flex;
  flex-direction: column;
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid var(--md-sys-color-outline-variant);
}

.nc-stream-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  padding: 6px 12px 6px 6px;
}

.nc-stream-body {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 4px 14px 14px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}

.nc-cred-box__head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}

.nc-cred-gen-row {
  display: flex;
  align-items: flex-end;
  gap: 8px;
}

.nc-cred-gen-row > :first-child {
  flex: 1;
}

.nc-member-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-member-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid var(--md-sys-color-outline-variant);
  cursor: pointer;
}

.nc-member-item__info {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-inline-size: 0;
  gap: 2px;
}

.nc-empty-hint {
  padding: 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
}

.nc-dry-run-box {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid var(--md-sys-color-outline-variant);
}

.nc-impact-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.nc-drawer-footer {
  display: flex;
  justify-content: space-between;
  align-items: center;
  width: 100%;
  gap: 12px;
}

.nc-drawer-footer__right {
  display: flex;
  align-items: center;
  gap: 8px;
}
</style>
