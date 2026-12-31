<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkCodeBlock,
  DkCopyable,
  DkDrawer,
  DkField,
  DkSection,
  DkSegmentedControl,
  DkSelect,
  DkSwitch,
  DkTabs,
  DkTonalRow,
  useToast,
  type DkSegmentOption,
  type DkSelectOption,
  type DkTabItem,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import {
  generateCatalogueKey,
  type CatalogueCapabilitiesResponse,
  type CatalogueCommitResponse,
  type CatalogueEdit,
  type CatalogueOverviewResponse,
  type CatalogueTransport,
  type Host,
  type Inbound,
  type InboundSecretPatch,
  type InboundStackCapability,
  type KeygenKind,
  type Listener,
  type Protocol,
  type Security,
  type TunnelNetwork,
  type VlessFlow,
  type XhttpMode,
} from '../api/accessApi.ts'
import { formatImpactToken, useAccessCatalogueMutations } from '../composables/useAccessCatalogue.ts'

const props = defineProps<{
  open: boolean
  inboundId: string | null
  initialInbound: Inbound | null
  isClone?: boolean
  overview: CatalogueOverviewResponse
  capabilities: CatalogueCapabilitiesResponse | null
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  saved: []
}>()

const { t } = useConsoleI18n()
const toast = useToast()
const { commitEdits } = useAccessCatalogueMutations()

const activeTab = ref<string>('basic')
const busy = ref(false)
const dryRunResult = ref<CatalogueCommitResponse | null>(null)

// Tab 1: Basic
const remark = ref('')
const tag = ref('')
const enabled = ref(true)
const listen = ref('')
const listener = ref<Listener>('dedicated')
const port = ref('8444')
const expiresDate = ref('')
const createDefaultHost = ref(true)

// Tab 2: Protocol
const protocol = ref<Protocol>('vless')
const flow = ref<string>('none')
const vlessEncryption = ref(false)
const fallbackParent = ref('')

// Tunnel fields
const tunnelListen = ref('127.0.0.1')
const tunnelNetwork = ref<TunnelNetwork>('tcp')
const tunnelTarget = ref('')
const tunnelTargetPort = ref('443')
const tunnelSources = ref('127.0.0.1/32')

// Tun fields
const tunNamespace = ref('')
const tunInterface = ref('tun0')
const tunGateway = ref('10.200.0.1/24')
const tunSources = ref('10.200.0.0/24')
const tunDestinations = ref('0.0.0.0/0')

// Tab 3: Transport
const transport = ref<CatalogueTransport>('xhttp')
const path = ref('')
const xhttpMode = ref<string>('auto')
const udsSocket = ref('')

// Tab 4: Security
const security = ref<Security>('tls')
const realityTarget = ref('')
const realityServerNames = ref('')
const xver = ref<string>('0')

// Tab 5: Sniffing
const sniffing = ref(true)
const sniffingOverride = ref<string[]>(['http', 'tls', 'quic'])
const routeOnly = ref(false)

// Tab 6: Advanced JSON
const streamExtra = ref('')
type JsonPreviewSlice = 'all' | 'settings' | 'stream' | 'sniffing'
const jsonPreviewSlice = ref<JsonPreviewSlice>('all')

// 1-Click Server Keygen & Manual Paste state
const keygenBusy = ref<KeygenKind | null>(null)
const ssMethod = ref<'2022-blake3-aes-128-gcm' | '2022-blake3-aes-256-gcm' | '2022-blake3-chacha20-poly1305'>('2022-blake3-aes-128-gcm')
const generatedVlessEnc = ref<{ encryption: string; decryption: string } | null>(null)
const generatedUuid = ref('')
const generatedSsPassword = ref('')
const wgPrivateKey = ref('')
const wgPublicKey = ref('')
const realityPrivateKey = ref('')
const realityPublicKey = ref('')
const realityShortId = ref('')

const SNIFFING_PROTOCOLS = ['http', 'tls', 'quic', 'fakedns'] as const
const STREAM_EXTRA_MAX_BYTES = 4096

const tabs = computed<DkTabItem[]>(() => [
  { id: 'basic', label: t('access.inbounds.tabBasic'), icon: 'sliders' },
  { id: 'protocol', label: t('access.inbounds.tabProtocol'), icon: 'cpu' },
  { id: 'transport', label: t('access.inbounds.tabTransport'), icon: 'cable' },
  { id: 'security', label: t('access.inbounds.tabSecurity'), icon: 'shield-check' },
  { id: 'sniffing', label: t('access.inbounds.tabSniffing'), icon: 'radar' },
  { id: 'advanced', label: t('access.inbounds.tabAdvanced'), icon: 'code' },
])

const combinations = computed<InboundStackCapability[]>(() =>
  props.capabilities?.combinations ?? [],
)

const protocolOptions = computed<DkSelectOption[]>(() => {
  const seen = new Set<Protocol>()
  const opts: DkSelectOption[] = []
  for (const cap of combinations.value) {
    if (seen.has(cap.protocol)) continue
    seen.add(cap.protocol)
    opts.push({ value: cap.protocol, label: `${cap.protocol} (${cap.runtime})` })
  }
  return opts
})

const capsForProtocol = computed<InboundStackCapability[]>(() =>
  combinations.value.filter(c => c.protocol === protocol.value),
)

const transportOptions = computed<DkSelectOption[]>(() => {
  const seen = new Set<CatalogueTransport>()
  const opts: DkSelectOption[] = []
  for (const cap of capsForProtocol.value) {
    if (seen.has(cap.transport)) continue
    seen.add(cap.transport)
    opts.push({ value: cap.transport, label: cap.transport })
  }
  return opts
})

const capsForProtocolTransport = computed<InboundStackCapability[]>(() =>
  capsForProtocol.value.filter(c => c.transport === transport.value),
)

const securityOptions = computed<DkSelectOption[]>(() => {
  const seen = new Set<Security>()
  const opts: DkSelectOption[] = []
  for (const cap of capsForProtocolTransport.value) {
    if (seen.has(cap.security)) continue
    seen.add(cap.security)
    opts.push({ value: cap.security, label: securityOptionLabel(cap.security) })
  }
  return opts
})

const listenerOptions = computed<DkSelectOption[]>(() => {
  const seen = new Set<Listener>()
  const opts: DkSelectOption[] = []
  // Show all listeners supported by the current protocol so Basic tab can switch dedicated <-> shared-https directly
  for (const cap of capsForProtocol.value) {
    if (seen.has(cap.listener)) continue
    seen.add(cap.listener)
    opts.push({ value: cap.listener, label: listenerOptionLabel(cap.listener) })
  }
  return opts
})

function securityOptionLabel(sec: Security): string {
  if (sec === 'reality') return t('access.hosts.securityReality')
  if (sec === 'tls') return t('access.hosts.securityTls')
  return t('access.hosts.securityNone')
}

function listenerOptionLabel(lis: Listener): string {
  if (lis === 'shared-https') return t('access.inbounds.listenerSharedHttps')
  if (lis === 'fallback') return t('access.inbounds.listenerFallback')
  if (lis === 'namespace') return t('access.inbounds.listenerNamespace')
  return t('access.inbounds.listenerDedicated')
}

const fallbackParentOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = []
  for (const [id, ib] of Object.entries(props.overview.catalogue.inbounds)) {
    if (id === props.inboundId) continue
    if (ib.listener === 'dedicated' && ib.security === 'tls') {
      opts.push({ value: id, label: `${ib.remark} (:${ib.port})` })
    }
  }
  return opts
})

const needsPort = computed(() => listener.value === 'dedicated')
const isSharedHttps = computed(() => listener.value === 'shared-https')
const needsPath = computed(() =>
  listener.value === 'shared-https'
  || transport.value === 'xhttp'
  || transport.value === 'ws'
  || transport.value === 'httpupgrade'
  || transport.value === 'grpc',
)
const needsFallbackParent = computed(() => listener.value === 'fallback')
const isXhttp = computed(() => transport.value === 'xhttp')
const isVless = computed(() => protocol.value === 'vless')
const supportsVlessFlow = computed(() => isVless.value && transport.value === 'raw')
const isShadowsocks = computed(() => protocol.value === 'shadowsocks' || protocol.value === 'shadowsocks-2022')
const isWireguard = computed(() => protocol.value === 'wireguard' || protocol.value === 'amneziawg')
const isTunnel = computed(() => protocol.value === 'tunnel')
const isTun = computed(() => protocol.value === 'tun')
const isReality = computed(() => security.value === 'reality')
const isTls = computed(() => security.value === 'tls')
const canCreateDefaultHost = computed(() =>
  !props.inboundId && !isTunnel.value && !isTun.value,
)

const ssMethodOptions: DkSelectOption[] = [
  { value: '2022-blake3-aes-128-gcm', label: '2022-blake3-aes-128-gcm (16B)' },
  { value: '2022-blake3-aes-256-gcm', label: '2022-blake3-aes-256-gcm (32B)' },
  { value: '2022-blake3-chacha20-poly1305', label: '2022-blake3-chacha20-poly1305 (32B)' },
]

const ssKeygenKind = computed<KeygenKind>(() =>
  ssMethod.value === '2022-blake3-aes-128-gcm' ? 'ss2022_aes128' : 'ss2022_aes256',
)

const jsonSliceOptions = computed<DkSegmentOption[]>(() => [
  { value: 'all', label: t('access.inbounds.jsonSliceAll') },
  { value: 'settings', label: t('access.inbounds.jsonSliceSettings') },
  { value: 'stream', label: t('access.inbounds.jsonSliceStream') },
  { value: 'sniffing', label: t('access.inbounds.jsonSliceSniffing') },
])

const xhttpModeOptions: DkSelectOption[] = [
  { value: 'auto', label: 'auto' },
  { value: 'stream-one', label: 'stream-one' },
  { value: 'stream-up', label: 'stream-up' },
  { value: 'packet-up', label: 'packet-up' },
]

const flowOptions: DkSelectOption[] = [
  { value: 'none', label: 'none' },
  { value: 'vision', label: 'xtls-rprx-vision' },
]

const tunnelNetworkOptions: DkSelectOption[] = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'both', label: 'TCP + UDP' },
]

const xverOptions: DkSelectOption[] = [
  { value: '0', label: '0 (Off)' },
  { value: '1', label: '1 (PROXY v1)' },
  { value: '2', label: '2 (PROXY v2)' },
]

const drawerTitle = computed(() => {
  if (props.inboundId) return t('access.inbounds.drawerEditTitle')
  if (props.isClone) return t('access.inbounds.drawerCloneTitle')
  return t('access.inbounds.drawerCreateTitle')
})

// Live JSON validation for stream_extra
const streamExtraValidation = computed(() => {
  const raw = streamExtra.value.trim()
  if (!raw) {
    return { bytes: 0, valid: true, error: '', warning: '' }
  }
  const bytes = new TextEncoder().encode(raw).length
  if (bytes > STREAM_EXTRA_MAX_BYTES) {
    return {
      bytes,
      valid: false,
      error: t('access.inbounds.streamExtraTooLarge', { bytes }),
      warning: '',
    }
  }
  try {
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        bytes,
        valid: false,
        error: t('access.inbounds.streamExtraInvalidJson'),
        warning: '',
      }
    }
    const obj = parsed as Record<string, unknown>
    const hasReserved = 'network' in obj || 'security' in obj
    return {
      bytes,
      valid: true,
      error: '',
      warning: hasReserved ? t('access.inbounds.streamExtraReservedKeys') : '',
    }
  } catch {
    return {
      bytes,
      valid: false,
      error: t('access.inbounds.streamExtraInvalidJson'),
      warning: '',
    }
  }
})

function pad2(n: number): string {
  return String(n).padStart(2, '0')
}

function unixToDateInput(ts?: number | null): string {
  if (!ts) return ''
  const d = new Date(ts * 1000)
  if (Number.isNaN(d.getTime())) return ''
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`
}

function dateInputToUnix(raw: string): number | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const ms = Date.parse(`${trimmed}T23:59:59Z`)
  if (!Number.isFinite(ms) || ms <= 0) return null
  return Math.floor(ms / 1000)
}

function splitList(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map(s => s.trim())
    .filter(Boolean)
}

function toggleSniffingOverride(proto: string, checked: boolean) {
  if (checked) {
    if (!sniffingOverride.value.includes(proto)) {
      sniffingOverride.value = [...sniffingOverride.value, proto]
    }
  } else {
    sniffingOverride.value = sniffingOverride.value.filter(item => item !== proto)
  }
}

function snapToValidCombination(prefer?: { listener?: Listener }) {
  const caps = capsForProtocol.value
  if (caps.length === 0) return

  if (prefer?.listener) {
    const exact = caps.find(
      c => c.listener === prefer.listener && c.transport === transport.value && c.security === security.value,
    )
    if (exact) return
    const byListenerTransport = caps.find(c => c.listener === prefer.listener && c.transport === transport.value)
    if (byListenerTransport) {
      security.value = byListenerTransport.security
      return
    }
    const byListener = caps.find(c => c.listener === prefer.listener)
    if (byListener) {
      transport.value = byListener.transport
      security.value = byListener.security
      return
    }
  }

  // Ensure transport is valid for protocol
  if (!caps.some(c => c.transport === transport.value)) {
    transport.value = caps[0]!.transport
  }
  const byTr = caps.filter(c => c.transport === transport.value)
  // Ensure security is valid for (protocol, transport)
  if (!byTr.some(c => c.security === security.value)) {
    security.value = byTr[0]!.security
  }
  const byTrSec = byTr.filter(c => c.security === security.value)
  // Ensure listener is valid for (protocol, transport, security)
  if (!byTrSec.some(c => c.listener === listener.value)) {
    listener.value = byTrSec[0]!.listener
  }
}

function resetForm() {
  activeTab.value = 'basic'
  dryRunResult.value = null
  jsonPreviewSlice.value = 'all'
  keygenBusy.value = null
  ssMethod.value = '2022-blake3-aes-128-gcm'
  generatedVlessEnc.value = null
  generatedUuid.value = ''
  generatedSsPassword.value = ''
  wgPrivateKey.value = ''
  wgPublicKey.value = ''
  realityPrivateKey.value = ''
  realityPublicKey.value = ''
  realityShortId.value = ''

  tunnelListen.value = '127.0.0.1'
  tunnelNetwork.value = 'tcp'
  tunnelTarget.value = ''
  tunnelTargetPort.value = '443'
  tunnelSources.value = '127.0.0.1/32'
  tunNamespace.value = ''
  tunInterface.value = 'tun0'
  tunGateway.value = '10.200.0.1/24'
  tunSources.value = '10.200.0.0/24'
  tunDestinations.value = '0.0.0.0/0'

  const ib = props.initialInbound
  if (ib) {
    remark.value = ib.remark
    tag.value = ib.tag ?? ''
    enabled.value = ib.enabled
    listen.value = ib.listen ?? ''
    protocol.value = ib.protocol
    const matched = combinations.value.find(
      c => c.protocol === ib.protocol
        && (!ib.transport || c.transport === ib.transport)
        && (!ib.security || c.security === ib.security)
        && (!ib.listener || c.listener === ib.listener),
    )
    transport.value = ib.transport ?? matched?.transport ?? 'raw'
    security.value = ib.security ?? matched?.security ?? 'none'
    listener.value = ib.listener ?? matched?.listener ?? 'dedicated'
    port.value = String(ib.port || 0)
    expiresDate.value = unixToDateInput(ib.expires)
    path.value = ib.path || ''
    udsSocket.value = ib.uds_socket ?? ''
    fallbackParent.value = ib.fallback_parent || ''
    xhttpMode.value = ib.xhttp_mode || 'auto'
    flow.value = ib.flow || 'none'
    vlessEncryption.value = Boolean(ib.vless_encryption)
    realityTarget.value = ib.reality_target ?? ''
    realityServerNames.value = (ib.reality_server_names ?? []).join(', ')
    xver.value = String(ib.xver ?? 0)
    sniffing.value = ib.sniffing !== false
    sniffingOverride.value = ib.sniffing_override && ib.sniffing_override.length > 0
      ? [...ib.sniffing_override]
      : ['http', 'tls', 'quic']
    routeOnly.value = Boolean(ib.route_only)
    streamExtra.value = ib.stream_extra ?? ''
    createDefaultHost.value = Boolean(props.isClone)
    if (ib.tunnel) {
      tunnelListen.value = ib.tunnel.listen
      tunnelNetwork.value = ib.tunnel.network
      tunnelTarget.value = ib.tunnel.target
      tunnelTargetPort.value = String(ib.tunnel.target_port)
      tunnelSources.value = ib.tunnel.sources.join('\n')
    }
    if (ib.tun) {
      tunNamespace.value = ib.tun.namespace
      tunInterface.value = ib.tun.interface
      tunGateway.value = ib.tun.gateway.join(', ')
      tunSources.value = ib.tun.sources.join(', ')
      tunDestinations.value = ib.tun.destinations.join(', ')
    }
    return
  }

  // Fresh create defaults
  const firstCap = combinations.value[0]
  remark.value = ''
  tag.value = ''
  enabled.value = true
  listen.value = ''
  protocol.value = firstCap?.protocol ?? 'vless'
  transport.value = firstCap?.transport ?? 'xhttp'
  security.value = firstCap?.security ?? 'tls'
  listener.value = firstCap?.listener ?? 'dedicated'
  port.value = '8444'
  expiresDate.value = ''
  path.value = ''
  udsSocket.value = ''
  fallbackParent.value = ''
  xhttpMode.value = 'auto'
  flow.value = 'none'
  vlessEncryption.value = false
  realityTarget.value = props.overview.reality_domain ? `${props.overview.reality_domain}:443` : ''
  realityServerNames.value = props.overview.reality_domain || ''
  xver.value = '0'
  sniffing.value = true
  sniffingOverride.value = ['http', 'tls', 'quic']
  routeOnly.value = false
  streamExtra.value = ''
  createDefaultHost.value = true
}

watch(
  () => [props.open, props.inboundId, props.initialInbound, props.isClone],
  ([isOpen]) => {
    if (isOpen) resetForm()
  },
  { immediate: true },
)

function onProtocolChange(next: string) {
  protocol.value = next as Protocol
  snapToValidCombination()
  if (transport.value !== 'raw') {
    flow.value = 'none'
  }
}

function onTransportChange(next: string) {
  transport.value = next as CatalogueTransport
  snapToValidCombination()
  if (transport.value !== 'raw') {
    flow.value = 'none'
  }
}

function onSecurityChange(next: string) {
  security.value = next as Security
  snapToValidCombination()
  if (transport.value !== 'raw') {
    flow.value = 'none'
  }
}

function onListenerChange(next: string) {
  listener.value = next as Listener
  snapToValidCombination({ listener: listener.value })
  if (transport.value !== 'raw') {
    flow.value = 'none'
  }
}

function buildPayload(): Inbound {
  const parsedXver = Number.parseInt(xver.value, 10)
  const serverNames = splitList(realityServerNames.value)
  const trimmedExtra = streamExtra.value.trim()
  const trimmedTag = tag.value.trim()
  const trimmedListen = listen.value.trim()
  const trimmedUds = udsSocket.value.trim()
  const trimmedRealityTarget = realityTarget.value.trim()

  return {
    remark: remark.value.trim(),
    tag: trimmedTag || null,
    protocol: protocol.value,
    transport: transport.value,
    security: security.value,
    listener: listener.value,
    listen: trimmedListen || null,
    port: needsPort.value ? (Number.parseInt(port.value, 10) || 0) : 0,
    path: needsPath.value ? path.value.trim() : '',
    uds_socket: isSharedHttps.value && trimmedUds ? trimmedUds : null,
    fallback_parent: needsFallbackParent.value && fallbackParent.value ? fallbackParent.value : null,
    xhttp_mode: isXhttp.value && xhttpMode.value ? (xhttpMode.value as XhttpMode) : null,
    flow: supportsVlessFlow.value && flow.value && flow.value !== 'none' ? (flow.value as VlessFlow) : null,
    vless_encryption: isVless.value ? vlessEncryption.value : null,
    reality_target: isReality.value && trimmedRealityTarget ? trimmedRealityTarget : null,
    reality_server_names: isReality.value && serverNames.length > 0 ? serverNames : null,
    xver: (isReality.value || isTls.value) && Number.isFinite(parsedXver) && parsedXver > 0 ? parsedXver : null,
    sniffing: sniffing.value,
    sniffing_override: sniffing.value && sniffingOverride.value.length > 0 ? [...sniffingOverride.value] : null,
    route_only: sniffing.value ? routeOnly.value : null,
    stream_extra: trimmedExtra || null,
    enabled: enabled.value,
    expires: dateInputToUnix(expiresDate.value),
    tunnel: isTunnel.value
      ? {
          listen: tunnelListen.value.trim(),
          network: tunnelNetwork.value,
          sources: splitList(tunnelSources.value),
          target: tunnelTarget.value.trim(),
          target_port: Number.parseInt(tunnelTargetPort.value, 10) || 443,
        }
      : null,
    tun: isTun.value
      ? {
          namespace: tunNamespace.value.trim(),
          interface: tunInterface.value.trim(),
          gateway: splitList(tunGateway.value),
          sources: splitList(tunSources.value),
          destinations: splitList(tunDestinations.value),
        }
      : null,
  }
}

const activePreviewJson = computed(() => {
  const payload = buildPayload()
  if (jsonPreviewSlice.value === 'settings') {
    const slice: Record<string, unknown> = {
      protocol: payload.protocol,
    }
    if (payload.flow) slice.flow = payload.flow
    if (payload.vless_encryption !== null && payload.vless_encryption !== undefined) {
      slice.vless_encryption = payload.vless_encryption
    }
    if (payload.fallback_parent) slice.fallback_parent = payload.fallback_parent
    if (payload.tunnel) slice.tunnel = payload.tunnel
    if (payload.tun) slice.tun = payload.tun
    return JSON.stringify(slice, null, 2)
  }
  if (jsonPreviewSlice.value === 'stream') {
    let parsedExtra: Record<string, unknown> | undefined
    if (payload.stream_extra) {
      try {
        const parsed: unknown = JSON.parse(payload.stream_extra)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          parsedExtra = parsed as Record<string, unknown>
        }
      } catch {
        // Ignore partial JSON while user is typing
      }
    }
    const slice: Record<string, unknown> = {
      listener: payload.listener,
      transport: payload.transport,
      security: payload.security,
    }
    if (payload.listen) slice.listen = payload.listen
    if (payload.port) slice.port = payload.port
    if (payload.path) slice.path = payload.path
    if (payload.xhttp_mode) slice.xhttp_mode = payload.xhttp_mode
    if (payload.uds_socket) slice.uds_socket = payload.uds_socket
    if (payload.reality_target) slice.reality_target = payload.reality_target
    if (payload.reality_server_names) slice.reality_server_names = payload.reality_server_names
    if (payload.xver) slice.xver = payload.xver
    if (parsedExtra) slice.stream_extra = parsedExtra
    return JSON.stringify(slice, null, 2)
  }
  if (jsonPreviewSlice.value === 'sniffing') {
    return JSON.stringify(
      {
        enabled: Boolean(payload.sniffing),
        destOverride: payload.sniffing_override ?? [],
        routeOnly: Boolean(payload.route_only),
      },
      null,
      2,
    )
  }
  return JSON.stringify(payload, null, 2)
})

async function runKeygen(kind: KeygenKind) {
  keygenBusy.value = kind
  try {
    const res = await generateCatalogueKey({ kind })
    if (kind === 'vless_encryption' && res.encryption && res.decryption) {
      generatedVlessEnc.value = {
        encryption: res.encryption,
        decryption: res.decryption,
      }
      vlessEncryption.value = true
    } else if (kind === 'uuid' && res.uuid) {
      generatedUuid.value = res.uuid
    } else if ((kind === 'ss2022_aes128' || kind === 'ss2022_aes256') && res.password) {
      generatedSsPassword.value = res.password
    } else if (kind === 'wireguard' && res.private_key && res.public_key) {
      wgPrivateKey.value = res.private_key
      wgPublicKey.value = res.public_key
    } else if (kind === 'x25519' && res.private_key && res.public_key) {
      realityPrivateKey.value = res.private_key
      realityPublicKey.value = res.public_key
    } else if (kind === 'short_id' && res.short_id) {
      realityShortId.value = res.short_id
    }
    toast.success(t('access.inbounds.keygenSuccessToast'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    keygenBusy.value = null
  }
}

async function copyPreviewJson() {
  try {
    await navigator.clipboard.writeText(activePreviewJson.value)
    toast.success(t('access.inbounds.jsonCopiedToast'))
  } catch {
    toast.error(t('access.common.copyFailed'))
  }
}

function buildDefaultHostForInbound(inboundUuid: string, ib: Inbound): Host {
  const maxOrder = Object.values(props.overview.catalogue.hosts).reduce(
    (max, item) => Math.max(max, item.order ?? 0),
    0,
  )
  const dialAddr = props.overview.domain || props.overview.ipv4 || props.overview.ipv6
  const dialPort = ib.port > 0 ? ib.port : 443
  return {
    node: 'local',
    remark: ib.remark,
    description: '',
    inbound: inboundUuid,
    addresses: dialAddr ? [dialAddr] : [],
    port: dialPort,
    order: maxOrder + 10,
    weight: 10,
    tags: [],
    enabled: true,
    formats: ['xray', 'mihomo'],
    security: 'same',
    sni: '',
    fingerprint: 'chrome',
    alpn: [],
    host_header: '',
    path: '',
    mihomo_ip_version: 'dual',
    mihomo_udp: true,
    mux_enabled: null,
  }
}

function buildSecretPatch(): InboundSecretPatch | null {
  const clientUuid = isVless.value ? (generatedUuid.value.trim() || null) : null
  const password = isShadowsocks.value ? (generatedSsPassword.value.trim() || null) : null
  const ssMethodVal = password && isShadowsocks.value ? ssMethod.value : null
  const realityPriv = isReality.value ? (realityPrivateKey.value.trim() || null) : null
  const realitySid = isReality.value ? (realityShortId.value.trim() || null) : null
  const vlessEnc = isVless.value && generatedVlessEnc.value
    ? {
        encryption: generatedVlessEnc.value.encryption,
        decryption: generatedVlessEnc.value.decryption,
      }
    : null
  const wgPriv = isWireguard.value ? (wgPrivateKey.value.trim() || null) : null

  if (!clientUuid && !password && !ssMethodVal && !realityPriv && !realitySid && !vlessEnc && !wgPriv) {
    return null
  }
  return {
    client_uuid: clientUuid,
    password,
    ss_method: ssMethodVal,
    reality_private_key: realityPriv,
    reality_short_id: realitySid,
    vless_encryption_key: vlessEnc,
    wg_private_key: wgPriv,
    mldsa65_seed: null,
  }
}

async function runSubmit(dryRun: boolean) {
  if (!streamExtraValidation.value.valid) {
    activeTab.value = 'advanced'
    return
  }
  busy.value = true
  try {
    const value = buildPayload()
    const secrets = buildSecretPatch()

    let edits: CatalogueEdit[]
    let createdDefaultHost = false
    if (canCreateDefaultHost.value && createDefaultHost.value) {
      const newInboundId = crypto.randomUUID()
      const defaultHost = buildDefaultHostForInbound(newInboundId, value)
      if (defaultHost.addresses.length > 0) {
        edits = [
          { kind: 'inbound', id: newInboundId, value, secrets },
          { kind: 'host', id: null, value: defaultHost },
        ]
        createdDefaultHost = true
      } else {
        edits = [{ kind: 'inbound', id: props.inboundId, value, secrets }]
      }
    } else {
      edits = [{ kind: 'inbound', id: props.inboundId, value, secrets }]
    }

    const res = await commitEdits(
      edits,
      { dryRun, baseRevision: props.overview.revision },
    )
    if (dryRun) {
      dryRunResult.value = res
      return
    }

    toast.success(
      createdDefaultHost
        ? t('access.inbounds.savedWithHostToast', { remark: value.remark })
        : t('access.inbounds.savedToast', { remark: value.remark }),
    )
    emit('saved')
    emit('update:open', false)
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkDrawer
    :open="open"
    :title="drawerTitle"
    :subtitle="t('access.inbounds.drawerSubtitle')"
    width="lg"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-drawer-form">
      <DkBanner v-if="dryRunResult" tone="success" :title="t('access.common.impactTitle')">
        <div class="nc-impact-badges">
          <DkBadge
            v-for="tok in dryRunResult.impact_actions"
            :key="tok"
            :tone="formatImpactToken(tok, t).tone"
            size="sm"
          >
            {{ formatImpactToken(tok, t).label }}
          </DkBadge>
        </div>
      </DkBanner>

      <DkTabs v-model="activeTab" :items="tabs" :label="drawerTitle" />

      <!-- Tab 1: Basic -->
      <div v-show="activeTab === 'basic'" class="nc-tab-pane">
        <div class="nc-grid-2">
          <DkField
            v-model="remark"
            :label="t('access.inbounds.remarkLabel')"
            :placeholder="t('access.inbounds.remarkPlaceholder')"
            required
          />
          <DkField
            v-model="tag"
            :label="t('access.inbounds.tagLabel')"
            :placeholder="t('access.inbounds.tagPlaceholder')"
            :supporting-text="t('access.inbounds.tagHint')"
          />
        </div>

        <div class="nc-grid-2">
          <DkSelect
            :model-value="listener"
            :label="t('access.inbounds.listenerLabel')"
            :options="listenerOptions"
            @update:model-value="onListenerChange"
          />
          <DkField
            v-model="listen"
            :label="t('access.inbounds.listenLabel')"
            :placeholder="t('access.inbounds.listenPlaceholder')"
          />
        </div>

        <div class="nc-grid-2">
          <DkField
            v-if="needsPort"
            v-model="port"
            type="number"
            :label="t('access.inbounds.portLabel')"
            :supporting-text="t('access.inbounds.portHint')"
            required
          />
          <DkField
            v-model="expiresDate"
            type="date"
            :label="t('access.inbounds.expiresLabel')"
            :supporting-text="t('access.inbounds.expiresHint')"
          />
        </div>

        <DkSwitch v-model="enabled" justify="between" :label="t('access.inbounds.enabledLabel')" />

        <DkSwitch
          v-if="canCreateDefaultHost"
          v-model="createDefaultHost"
          justify="between"
          :label="t('access.inbounds.createDefaultHostLabel')"
          :description="t('access.inbounds.createDefaultHostDesc')"
        />
      </div>

      <!-- Tab 2: Protocol -->
      <div v-show="activeTab === 'protocol'" class="nc-tab-pane">
        <DkSelect
          :model-value="protocol"
          :label="t('access.inbounds.protocolLabel')"
          :options="protocolOptions"
          @update:model-value="onProtocolChange"
        />

        <template v-if="isVless">
          <DkSelect
            v-if="supportsVlessFlow"
            v-model="flow"
            :label="t('access.inbounds.flowLabel')"
            :options="flowOptions"
          />
          <DkSwitch
            v-model="vlessEncryption"
            justify="between"
            :label="t('access.inbounds.vlessEncLabel')"
          />
          <DkSection :title="t('access.inbounds.keygenSectionTitle')">
            <div class="nc-keygen-field-row">
              <DkField
                v-model="generatedUuid"
                class="nc-keygen-field-row__input"
                :label="t('access.inbounds.keygenUuidLabel')"
                :placeholder="t('access.inbounds.keygenUuidPlaceholder')"
              />
              <DkButton
                variant="tonal"
                size="sm"
                icon="key"
                :loading="keygenBusy === 'uuid'"
                :disabled="keygenBusy !== null"
                @click="runKeygen('uuid')"
              >
                {{ t('access.inbounds.keygenGenerateAction') }}
              </DkButton>
            </div>
            <div class="nc-keygen-actions">
              <DkButton
                variant="tonal"
                size="sm"
                icon="sparkles"
                :loading="keygenBusy === 'vless_encryption'"
                :disabled="keygenBusy !== null"
                @click="runKeygen('vless_encryption')"
              >
                {{ t('access.inbounds.keygenVlessEncAction') }}
              </DkButton>
            </div>
            <div v-if="generatedVlessEnc" class="nc-keygen-output">
              <DkTonalRow :label="t('access.inbounds.keygenEncryptionLabel')">
                <DkCopyable :value="generatedVlessEnc.encryption" mono />
              </DkTonalRow>
              <DkTonalRow :label="t('access.inbounds.keygenDecryptionLabel')">
                <DkCopyable :value="generatedVlessEnc.decryption" mono />
              </DkTonalRow>
            </div>
          </DkSection>
        </template>

        <DkSection v-if="isShadowsocks" :title="t('access.inbounds.keygenSectionTitle')">
          <DkSelect
            :model-value="ssMethod"
            :label="t('access.inbounds.keygenSsMethodLabel')"
            :options="ssMethodOptions"
            @update:model-value="v => { ssMethod = v as typeof ssMethod }"
          />
          <div class="nc-keygen-field-row">
            <DkField
              v-model="generatedSsPassword"
              class="nc-keygen-field-row__input"
              :label="t('access.inbounds.keygenPasswordLabel')"
              :placeholder="t('access.inbounds.keygenPasswordPlaceholder')"
            />
            <DkButton
              variant="tonal"
              size="sm"
              icon="key"
              :loading="keygenBusy === ssKeygenKind"
              :disabled="keygenBusy !== null"
              @click="runKeygen(ssKeygenKind)"
            >
              {{ t('access.inbounds.keygenGenerateAction') }}
            </DkButton>
          </div>
        </DkSection>

        <DkSection v-if="isWireguard" :title="t('access.inbounds.keygenSectionTitle')">
          <div class="nc-keygen-field-row">
            <DkField
              :model-value="wgPrivateKey"
              class="nc-keygen-field-row__input"
              :label="t('access.inbounds.keygenPrivateKeyLabel')"
              :placeholder="t('access.inbounds.keygenPrivateKeyPlaceholder')"
              @update:model-value="v => { wgPrivateKey = v; wgPublicKey = '' }"
            />
            <DkButton
              variant="tonal"
              size="sm"
              icon="key-round"
              :loading="keygenBusy === 'wireguard'"
              :disabled="keygenBusy !== null"
              @click="runKeygen('wireguard')"
            >
              {{ t('access.inbounds.keygenGenerateAction') }}
            </DkButton>
          </div>
          <div v-if="wgPublicKey" class="nc-keygen-output">
            <DkTonalRow :label="t('access.inbounds.keygenPublicKeyLabel')">
              <DkCopyable :value="wgPublicKey" mono />
            </DkTonalRow>
          </div>
        </DkSection>

        <DkSelect
          v-if="needsFallbackParent"
          v-model="fallbackParent"
          :label="t('access.inbounds.fallbackParentLabel')"
          :options="fallbackParentOptions"
        />

        <DkSection v-if="isTunnel" :title="t('access.inbounds.tunnelSection')">
          <div class="nc-grid-2">
            <DkField v-model="tunnelListen" :label="t('access.inbounds.tunnelListenLabel')" />
            <DkSelect
              :model-value="tunnelNetwork"
              :label="t('access.inbounds.tunnelNetworkLabel')"
              :options="tunnelNetworkOptions"
              @update:model-value="v => { tunnelNetwork = v as TunnelNetwork }"
            />
            <DkField v-model="tunnelTarget" :label="t('access.inbounds.tunnelTargetLabel')" />
            <DkField v-model="tunnelTargetPort" type="number" :label="t('access.inbounds.tunnelTargetPortLabel')" />
          </div>
          <DkField
            v-model="tunnelSources"
            type="textarea"
            :rows="2"
            :label="t('access.inbounds.tunnelSourcesLabel')"
          />
        </DkSection>

        <DkSection v-if="isTun" :title="t('access.inbounds.tunSection')">
          <div class="nc-grid-2">
            <DkField v-model="tunNamespace" :label="t('access.inbounds.tunNamespaceLabel')" />
            <DkField v-model="tunInterface" :label="t('access.inbounds.tunInterfaceLabel')" />
          </div>
          <DkField v-model="tunGateway" :label="t('access.inbounds.tunGatewayLabel')" />
          <DkField v-model="tunSources" :label="t('access.inbounds.tunSourcesLabel')" />
          <DkField v-model="tunDestinations" :label="t('access.inbounds.tunDestinationsLabel')" />
        </DkSection>
      </div>

      <!-- Tab 3: Transport -->
      <div v-show="activeTab === 'transport'" class="nc-tab-pane">
        <div class="nc-grid-2">
          <DkSelect
            :model-value="transport"
            :label="t('access.inbounds.transportLabel')"
            :options="transportOptions"
            @update:model-value="onTransportChange"
          />
          <DkSelect
            v-if="isXhttp"
            v-model="xhttpMode"
            :label="t('access.inbounds.xhttpModeLabel')"
            :options="xhttpModeOptions"
          />
        </div>

        <DkField
          v-if="needsPath"
          v-model="path"
          :label="t('access.inbounds.pathLabelInput')"
          placeholder="/api/v1/stream"
          :supporting-text="t('access.inbounds.pathHint')"
        />

        <DkField
          v-if="isSharedHttps"
          v-model="udsSocket"
          :label="t('access.inbounds.udsSocketLabel')"
          :placeholder="t('access.inbounds.udsSocketPlaceholder')"
          :supporting-text="t('access.inbounds.udsSocketHint')"
        />
      </div>

      <!-- Tab 4: Security -->
      <div v-show="activeTab === 'security'" class="nc-tab-pane">
        <div class="nc-grid-2">
          <DkSelect
            :model-value="security"
            :label="t('access.inbounds.securityLabel')"
            :options="securityOptions"
            @update:model-value="onSecurityChange"
          />
          <DkSelect
            v-if="isReality || isTls"
            v-model="xver"
            :label="t('access.inbounds.xverLabel')"
            :options="xverOptions"
          />
        </div>

        <template v-if="isReality">
          <DkField
            v-model="realityTarget"
            :label="t('access.inbounds.realityTargetLabel')"
            :placeholder="t('access.inbounds.realityTargetPlaceholder')"
          />
          <DkField
            v-model="realityServerNames"
            type="textarea"
            :rows="2"
            :label="t('access.inbounds.realityServerNamesLabel')"
            :placeholder="t('access.inbounds.realityServerNamesPlaceholder')"
            :supporting-text="t('access.inbounds.realityServerNamesHint')"
          />
          <DkTonalRow
            :label="t('access.inbounds.realityKeyStatusTitle')"
            :description="t('access.inbounds.realityKeyStatusDesc')"
          >
            <DkBadge tone="info" size="sm">{{ t('access.inbounds.pqSafeBadge') }}</DkBadge>
          </DkTonalRow>

          <DkSection :title="t('access.inbounds.keygenSectionTitle')">
            <div class="nc-keygen-field-row">
              <DkField
                :model-value="realityPrivateKey"
                class="nc-keygen-field-row__input"
                :label="t('access.inbounds.keygenPrivateKeyLabel')"
                :placeholder="t('access.inbounds.keygenPrivateKeyPlaceholder')"
                @update:model-value="v => { realityPrivateKey = v; realityPublicKey = '' }"
              />
              <DkButton
                variant="tonal"
                size="sm"
                icon="key-round"
                :loading="keygenBusy === 'x25519'"
                :disabled="keygenBusy !== null"
                @click="runKeygen('x25519')"
              >
                {{ t('access.inbounds.keygenGenerateAction') }}
              </DkButton>
            </div>
            <div v-if="realityPublicKey" class="nc-keygen-output">
              <DkTonalRow :label="t('access.inbounds.keygenPublicKeyLabel')">
                <DkCopyable :value="realityPublicKey" mono />
              </DkTonalRow>
            </div>
            <div class="nc-keygen-field-row">
              <DkField
                v-model="realityShortId"
                class="nc-keygen-field-row__input"
                :label="t('access.inbounds.keygenShortIdLabel')"
                :placeholder="t('access.inbounds.keygenShortIdPlaceholder')"
              />
              <DkButton
                variant="tonal"
                size="sm"
                icon="sparkles"
                :loading="keygenBusy === 'short_id'"
                :disabled="keygenBusy !== null"
                @click="runKeygen('short_id')"
              >
                {{ t('access.inbounds.keygenGenerateAction') }}
              </DkButton>
            </div>
          </DkSection>
        </template>

        <DkTonalRow
          v-else-if="isTls"
          :label="t('access.inbounds.tlsCertStatusTitle')"
          :description="t('access.inbounds.tlsCertStatusDesc', { domain: overview.domain || '-' })"
        >
          <DkBadge tone="success" size="sm">{{ t('access.hosts.securityTls') }}</DkBadge>
        </DkTonalRow>
      </div>

      <!-- Tab 5: Sniffing -->
      <div v-show="activeTab === 'sniffing'" class="nc-tab-pane">
        <DkSwitch
          v-model="sniffing"
          justify="between"
          :label="t('access.inbounds.sniffingLabel')"
          :description="t('access.inbounds.sniffingDesc')"
        />

        <template v-if="sniffing">
          <DkSection :title="t('access.inbounds.sniffingOverrideLabel')">
            <p class="nc-muted">{{ t('access.inbounds.sniffingOverrideHint') }}</p>
            <div class="nc-check-row">
              <DkCheckbox
                v-for="proto in SNIFFING_PROTOCOLS"
                :key="proto"
                :model-value="sniffingOverride.includes(proto)"
                :label="proto"
                @update:model-value="checked => toggleSniffingOverride(proto, checked)"
              />
            </div>
          </DkSection>

          <DkSwitch
            v-model="routeOnly"
            justify="between"
            :label="t('access.inbounds.routeOnlyLabel')"
            :description="t('access.inbounds.routeOnlyDesc')"
          />
        </template>
      </div>

      <!-- Tab 6: Advanced JSON -->
      <div v-show="activeTab === 'advanced'" class="nc-tab-pane">
        <div class="nc-json-header">
          <span class="nc-muted">{{ t('access.inbounds.streamExtraHint') }}</span>
          <DkBadge
            :tone="streamExtraValidation.valid ? 'neutral' : 'danger'"
            size="sm"
          >
            {{ t('access.inbounds.streamExtraBytes', { bytes: streamExtraValidation.bytes }) }}
          </DkBadge>
        </div>

        <DkField
          v-model="streamExtra"
          type="textarea"
          :rows="5"
          :label="t('access.inbounds.streamExtraLabel')"
          :placeholder="t('access.inbounds.streamExtraPlaceholder')"
          :error="streamExtraValidation.error || undefined"
        />

        <DkBanner
          v-if="streamExtraValidation.warning"
          tone="warning"
          :title="streamExtraValidation.warning"
        />

        <DkSection :title="t('access.inbounds.configPreviewTitle')">
          <div class="nc-preview-toolbar">
            <DkSegmentedControl
              :model-value="jsonPreviewSlice"
              :options="jsonSliceOptions"
              :label="t('access.inbounds.jsonSliceLabel')"
              hide-label
              @update:model-value="v => { jsonPreviewSlice = v as JsonPreviewSlice }"
            />
            <DkButton
              variant="tonal"
              size="sm"
              icon="copy"
              @click="copyPreviewJson"
            >
              {{ t('access.inbounds.copyJsonAction') }}
            </DkButton>
          </div>
          <DkCodeBlock :code="activePreviewJson" />
        </DkSection>
      </div>
    </div>

    <template #footer>
      <DkButton variant="text" :disabled="busy" @click="emit('update:open', false)">
        {{ t('access.common.cancel') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="shield-check"
        :loading="busy"
        :disabled="!streamExtraValidation.valid"
        @click="runSubmit(true)"
      >
        {{ t('access.common.dryRun') }}
      </DkButton>
      <DkButton
        variant="filled"
        icon="check"
        :loading="busy"
        :disabled="!streamExtraValidation.valid"
        @click="runSubmit(false)"
      >
        {{ t('access.common.save') }}
      </DkButton>
    </template>
  </DkDrawer>
</template>

<style scoped>
.nc-drawer-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.nc-tab-pane {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.nc-impact-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 4px;
}
.nc-check-row {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  padding-top: 4px;
}
.nc-json-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nc-preview-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.nc-keygen-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: 8px;
}
.nc-keygen-field-row {
  display: flex;
  align-items: flex-end;
  gap: 8px;
  margin-top: 8px;
}
.nc-keygen-field-row__input {
  flex: 1 1 auto;
  min-width: 0;
}
.nc-keygen-align {
  display: flex;
  align-items: flex-end;
  padding-bottom: 2px;
}
.nc-keygen-output {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 10px;
}
.nc-muted {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
