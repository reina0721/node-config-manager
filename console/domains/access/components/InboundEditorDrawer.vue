<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkCodeBlock,
  DkDrawer,
  DkField,
  DkSection,
  DkSegmentedControl,
  DkSelect,
  DkSwitch,
  DkTabs,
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
  type ProtocolCapabilityEntry,
  type Security,
  type TunnelNetwork,
  type VlessFlow,
  type XhttpMode,
} from '../api/accessApi.ts'
import { formatImpactToken, useAccessCatalogueMutations } from '../composables/useAccessCatalogue.ts'
import InboundProtocolTab from './inbound/InboundProtocolTab.vue'
import InboundSecurityTab from './inbound/InboundSecurityTab.vue'
import InboundTransportTab from './inbound/InboundTransportTab.vue'
import {
  buildProtocolSettings,
  buildSecuritySettings,
  buildTransportSettings,
  createDefaultProtocolDraft,
  createDefaultSecurityDraft,
  createDefaultTransportDraft,
  FALLBACK_SS2022_METHODS,
  FALLBACK_SS_AEAD_METHODS,
  hydrateProtocolDraft,
  hydrateSecurityDraft,
  hydrateTransportDraft,
  splitList,
  type InboundProtocolDraft,
  type InboundSecurityDraft,
  type InboundTransportDraft,
} from './inbound/inboundFormModel.ts'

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
const formSessionId = ref(0)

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
const protocolDraft = ref<InboundProtocolDraft>(createDefaultProtocolDraft('vless'))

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
const transportDraft = ref<InboundTransportDraft>(createDefaultTransportDraft())

// Tab 4: Security
const security = ref<Security>('tls')
const realityTarget = ref('')
const realityServerNames = ref('')
const xver = ref<string>('0')
const securityDraft = ref<InboundSecurityDraft>(createDefaultSecurityDraft())

// Tab 5: Sniffing
const sniffing = ref(true)
const sniffingOverride = ref<string[]>(['http', 'tls', 'quic'])
const routeOnly = ref(false)
const sniffingMetadataOnly = ref(false)
const sniffingDomainsExcluded = ref('')
const sniffingIpsExcluded = ref('')

// Tab 6: Advanced JSON
const streamExtra = ref('')
type JsonPreviewSlice = 'all' | 'settings' | 'stream' | 'sniffing'
const jsonPreviewSlice = ref<JsonPreviewSlice>('all')

// 1-Click Server Keygen & Manual Paste state
const keygenBusy = ref<KeygenKind | null>(null)
const generatedVlessEnc = ref<{ encryption: string; decryption: string } | null>(null)
const generatedUuid = ref('')
const generatedSsPassword = ref('')
const wgPrivateKey = ref('')
const wgPublicKey = ref('')
const realityPrivateKey = ref('')
const realityPublicKey = ref('')
const realityShortId = ref('')
const mldsa65Seed = ref('')
const mldsa65Verify = ref('')
const echConfigList = ref('')

const SNIFFING_PROTOCOLS = ['http', 'tls', 'quic', 'fakedns', 'fakedns+others'] as const
const STREAM_EXTRA_MAX_BYTES = 4096

const tabs = computed<DkTabItem[]>(() => [
  { id: 'basic', label: t('access.inbounds.tabBasic'), icon: 'sliders' },
  { id: 'protocol', label: t('access.inbounds.tabProtocol'), icon: 'cpu' },
  { id: 'transport', label: t('access.inbounds.tabTransport'), icon: 'cable' },
  { id: 'security', label: t('access.inbounds.tabSecurity'), icon: 'shield-check' },
  { id: 'sniffing', label: t('access.inbounds.tabSniffing'), icon: 'radar' },
  { id: 'advanced', label: t('access.inbounds.tabAdvanced'), icon: 'code' },
])

const protocolEntries = computed<ProtocolCapabilityEntry[]>(() =>
  props.capabilities?.protocols ?? [],
)

const combinations = computed<InboundStackCapability[]>(() =>
  props.capabilities?.combinations ?? [],
)

const currentProtocolCap = computed<ProtocolCapabilityEntry | null>(() =>
  protocolEntries.value.find(p => p.protocol === protocol.value) ?? null,
)

const protocolOptions = computed<DkSelectOption[]>(() => {
  if (protocolEntries.value.length > 0) {
    return protocolEntries.value.map(entry => ({
      value: entry.protocol,
      label: `${entry.protocol} (${entry.runtime})`,
    }))
  }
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
  const cap = currentProtocolCap.value
  if (cap && cap.transports.length > 0) {
    return cap.transports.map(tr => ({ value: tr, label: tr }))
  }
  const seen = new Set<CatalogueTransport>()
  const opts: DkSelectOption[] = []
  for (const c of capsForProtocol.value) {
    if (seen.has(c.transport)) continue
    seen.add(c.transport)
    opts.push({ value: c.transport, label: c.transport })
  }
  return opts
})

const capsForProtocolTransport = computed<InboundStackCapability[]>(() =>
  capsForProtocol.value.filter(c => c.transport === transport.value),
)

const securityOptions = computed<DkSelectOption[]>(() => {
  const cap = currentProtocolCap.value
  const fromMatrix = cap?.securities_by_transport?.[transport.value]
  if (fromMatrix && fromMatrix.length > 0) {
    return fromMatrix.map(sec => ({ value: sec, label: securityOptionLabel(sec) }))
  }
  const seen = new Set<Security>()
  const opts: DkSelectOption[] = []
  for (const c of capsForProtocolTransport.value) {
    if (seen.has(c.security)) continue
    seen.add(c.security)
    opts.push({ value: c.security, label: securityOptionLabel(c.security) })
  }
  return opts
})

const listenerOptions = computed<DkSelectOption[]>(() => {
  const cap = currentProtocolCap.value
  if (cap && cap.listeners.length > 0) {
    return cap.listeners.map(lis => ({ value: lis, label: listenerOptionLabel(lis) }))
  }
  const seen = new Set<Listener>()
  const opts: DkSelectOption[] = []
  for (const c of capsForProtocol.value) {
    if (seen.has(c.listener)) continue
    seen.add(c.listener)
    opts.push({ value: c.listener, label: listenerOptionLabel(c.listener) })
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
const supportsVlessFlow = computed(() => {
  const cap = currentProtocolCap.value
  const protoSupports = cap ? cap.supports_vision_flow : isVless.value
  return protoSupports && transport.value === 'raw' && (security.value === 'tls' || security.value === 'reality')
})
const supportsSniffing = computed(() => {
  const cap = currentProtocolCap.value
  return cap ? cap.supports_sniffing : !['tuic', 'amneziawg', 'mtproto'].includes(protocol.value)
})
const supportsSockopt = computed(() => {
  const cap = currentProtocolCap.value
  if (cap) return cap.runtime === 'xray'
  return !['hysteria2', 'tuic', 'masque', 'amneziawg', 'mtproto'].includes(protocol.value)
})
const isShadowsocks = computed(() => protocol.value === 'shadowsocks' || protocol.value === 'shadowsocks-2022')
const isWireguard = computed(() => protocol.value === 'wireguard' || protocol.value === 'amneziawg')
const isTunnel = computed(() => protocol.value === 'tunnel')
const isTun = computed(() => protocol.value === 'tun')
const isReality = computed(() => security.value === 'reality')
const isTls = computed(() => security.value === 'tls')
const canCreateDefaultHost = computed(() => {
  if (props.inboundId) return false
  const cap = currentProtocolCap.value
  if (cap) return cap.supports_host_projection
  return !isTunnel.value && !isTun.value
})

const jsonSliceOptions = computed<DkSegmentOption[]>(() => [
  { value: 'all', label: t('access.inbounds.jsonSliceAll') },
  { value: 'settings', label: t('access.inbounds.jsonSliceSettings') },
  { value: 'stream', label: t('access.inbounds.jsonSliceStream') },
  { value: 'sniffing', label: t('access.inbounds.jsonSliceSniffing') },
])

const drawerTitle = computed(() => {
  if (props.inboundId) return t('access.inbounds.drawerEditTitle')
  if (props.isClone) return t('access.inbounds.drawerCloneTitle')
  return t('access.inbounds.drawerCreateTitle')
})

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

function toggleSniffingOverride(proto: string, checked: boolean) {
  if (checked) {
    if (!sniffingOverride.value.includes(proto)) {
      sniffingOverride.value = [...sniffingOverride.value, proto]
    }
  } else {
    sniffingOverride.value = sniffingOverride.value.filter(item => item !== proto)
  }
}

function ensureValidSsMethod() {
  if (!isShadowsocks.value) return
  const allowed = currentProtocolCap.value?.allowed_ciphers
  const list = allowed && allowed.length > 0
    ? allowed
    : (protocol.value === 'shadowsocks' ? [...FALLBACK_SS_AEAD_METHODS] : [...FALLBACK_SS2022_METHODS])
  if (list.length > 0 && !list.includes(protocolDraft.value.ss_method)) {
    protocolDraft.value.ss_method = list[0]!
  }
}

function snapToValidCombination(prefer?: { listener?: Listener }) {
  const cap = currentProtocolCap.value
  const caps = capsForProtocol.value

  if (prefer?.listener && caps.length > 0) {
    const exact = caps.find(
      c => c.listener === prefer.listener && c.transport === transport.value && c.security === security.value,
    )
    if (!exact) {
      const byListenerTransport = caps.find(c => c.listener === prefer.listener && c.transport === transport.value)
      if (byListenerTransport) {
        security.value = byListenerTransport.security
      } else {
        const byListener = caps.find(c => c.listener === prefer.listener)
        if (byListener) {
          transport.value = byListener.transport
          security.value = byListener.security
        }
      }
    }
  }

  // Snap transport from ProtocolCapabilityEntry (or combinations fallback)
  const validTransports = cap?.transports ?? [...new Set(caps.map(c => c.transport))]
  if (validTransports.length > 0 && !validTransports.includes(transport.value)) {
    transport.value = validTransports[0]!
  }

  // Snap security from securities_by_transport[transport] (locks REALITY to raw | xhttp | grpc)
  const validSecurities = cap?.securities_by_transport?.[transport.value]
    ?? [...new Set(caps.filter(c => c.transport === transport.value).map(c => c.security))]
  if (validSecurities.length > 0 && !validSecurities.includes(security.value)) {
    security.value = validSecurities[0]!
  }

  // Snap listener
  const validListenersForCombo = caps
    .filter(c => c.transport === transport.value && c.security === security.value)
    .map(c => c.listener)
  const validListeners = validListenersForCombo.length > 0
    ? validListenersForCombo
    : (cap?.listeners ?? [])
  if (validListeners.length > 0 && !validListeners.includes(listener.value)) {
    listener.value = validListeners[0]!
  }

  // Deterministically prune incompatible flow & SS cipher
  if (!supportsVlessFlow.value) {
    flow.value = 'none'
  }
  if (!isVless.value) {
    vlessEncryption.value = false
  }
  ensureValidSsMethod()
}

function resetForm() {
  formSessionId.value += 1
  activeTab.value = 'basic'
  dryRunResult.value = null
  jsonPreviewSlice.value = 'all'
  keygenBusy.value = null
  generatedVlessEnc.value = null
  generatedUuid.value = ''
  generatedSsPassword.value = ''
  wgPrivateKey.value = ''
  wgPublicKey.value = ''
  realityPrivateKey.value = ''
  realityPublicKey.value = ''
  realityShortId.value = ''
  mldsa65Seed.value = ''
  mldsa65Verify.value = ''
  echConfigList.value = ''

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
    sniffingMetadataOnly.value = Boolean(ib.sniffing_metadata_only)
    sniffingDomainsExcluded.value = (ib.sniffing_domains_excluded ?? []).join('\n')
    sniffingIpsExcluded.value = (ib.sniffing_ips_excluded ?? []).join('\n')
    streamExtra.value = ib.stream_extra ?? ''
    createDefaultHost.value = Boolean(props.isClone)

    protocolDraft.value = hydrateProtocolDraft(ib)
    transportDraft.value = hydrateTransportDraft(ib)
    securityDraft.value = hydrateSecurityDraft(ib)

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
    ensureValidSsMethod()
    return
  }

  // Fresh create defaults
  const firstEntry = protocolEntries.value[0]
  const firstCap = combinations.value[0]
  const initProtocol: Protocol = firstEntry?.protocol ?? firstCap?.protocol ?? 'vless'
  remark.value = ''
  tag.value = ''
  enabled.value = true
  listen.value = ''
  protocol.value = initProtocol
  transport.value = firstEntry?.transports[0] ?? firstCap?.transport ?? 'xhttp'
  security.value = firstEntry?.securities_by_transport?.[transport.value]?.[0] ?? firstCap?.security ?? 'tls'
  listener.value = firstEntry?.listeners[0] ?? firstCap?.listener ?? 'dedicated'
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
  sniffingMetadataOnly.value = false
  sniffingDomainsExcluded.value = ''
  sniffingIpsExcluded.value = ''
  streamExtra.value = ''
  createDefaultHost.value = true
  protocolDraft.value = createDefaultProtocolDraft(initProtocol)
  transportDraft.value = createDefaultTransportDraft()
  securityDraft.value = createDefaultSecurityDraft()
  snapToValidCombination()
}

watch(
  () => [props.open, props.inboundId, props.initialInbound, props.isClone],
  ([isOpen]) => {
    if (isOpen) {
      resetForm()
    } else {
      formSessionId.value += 1
      keygenBusy.value = null
    }
  },
  { immediate: true },
)

function onProtocolChange(next: string) {
  protocol.value = next as Protocol
  snapToValidCombination()
}

function onTransportChange(next: string) {
  transport.value = next as CatalogueTransport
  snapToValidCombination()
}

function onSecurityChange(next: string) {
  security.value = next as Security
  snapToValidCombination()
}

function onListenerChange(next: string) {
  listener.value = next as Listener
  snapToValidCombination({ listener: listener.value })
}

function buildPayload(): Inbound {
  const parsedXver = Number.parseInt(xver.value, 10)
  const serverNames = splitList(realityServerNames.value)
  const trimmedExtra = streamExtra.value.trim()
  const trimmedTag = tag.value.trim()
  const trimmedListen = listen.value.trim()
  const trimmedUds = udsSocket.value.trim()
  const trimmedRealityTarget = realityTarget.value.trim()

  const activeFlow = supportsVlessFlow.value && flow.value && flow.value !== 'none'
    ? (flow.value as VlessFlow)
    : null

  const protocolSettings = buildProtocolSettings(protocol.value, protocolDraft.value, {
    vlessEncryption: isVless.value && vlessEncryption.value,
    isVisionFlow: activeFlow === 'vision',
  })
  const transportSettings = buildTransportSettings(transport.value, transportDraft.value, supportsSockopt.value)
  const securitySettings = buildSecuritySettings(security.value, securityDraft.value)

  const domainsExcl = supportsSniffing.value && sniffing.value ? splitList(sniffingDomainsExcluded.value) : []
  const ipsExcl = supportsSniffing.value && sniffing.value ? splitList(sniffingIpsExcluded.value) : []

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
    flow: activeFlow,
    vless_encryption: isVless.value ? vlessEncryption.value : null,
    reality_target: isReality.value && trimmedRealityTarget ? trimmedRealityTarget : null,
    reality_server_names: isReality.value && serverNames.length > 0 ? serverNames : null,
    xver: (isReality.value || isTls.value) && Number.isFinite(parsedXver) && parsedXver > 0 ? parsedXver : null,
    sniffing: supportsSniffing.value ? sniffing.value : false,
    sniffing_override: supportsSniffing.value && sniffing.value && sniffingOverride.value.length > 0
      ? [...sniffingOverride.value]
      : null,
    route_only: supportsSniffing.value && sniffing.value ? routeOnly.value : null,
    sniffing_metadata_only: supportsSniffing.value && sniffing.value && sniffingMetadataOnly.value ? true : null,
    sniffing_domains_excluded: domainsExcl.length > 0 ? domainsExcl : undefined,
    sniffing_ips_excluded: ipsExcl.length > 0 ? ipsExcl : undefined,
    stream_extra: trimmedExtra || null,
    enabled: enabled.value,
    expires: dateInputToUnix(expiresDate.value),
    protocol_settings: protocolSettings,
    transport_settings: transportSettings,
    security_settings: securitySettings,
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
    if (payload.protocol_settings) slice.protocol_settings = payload.protocol_settings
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
    if (payload.transport_settings) slice.transport_settings = payload.transport_settings
    if (payload.security_settings) slice.security_settings = payload.security_settings
    if (parsedExtra) slice.stream_extra = parsedExtra
    return JSON.stringify(slice, null, 2)
  }
  if (jsonPreviewSlice.value === 'sniffing') {
    return JSON.stringify(
      {
        enabled: Boolean(payload.sniffing),
        destOverride: payload.sniffing_override ?? [],
        routeOnly: Boolean(payload.route_only),
        metadataOnly: Boolean(payload.sniffing_metadata_only),
        domainsExcluded: payload.sniffing_domains_excluded ?? [],
        ipsExcluded: payload.sniffing_ips_excluded ?? [],
      },
      null,
      2,
    )
  }
  return JSON.stringify(payload, null, 2)
})

async function runKeygen(kind: KeygenKind) {
  const session = formSessionId.value
  keygenBusy.value = kind
  try {
    const serverName = kind === 'ech'
      ? (securityDraft.value.tls_server_name.trim() || props.overview.domain || null)
      : null
    const res = await generateCatalogueKey({ kind, server_name: serverName })
    if (session !== formSessionId.value) return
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
    } else if (kind === 'mldsa65' && res.mldsa65_seed) {
      mldsa65Seed.value = res.mldsa65_seed
      mldsa65Verify.value = res.mldsa65_verify ?? ''
    } else if (kind === 'ech' && res.ech_server_keys) {
      securityDraft.value.tls_ech_server_keys = res.ech_server_keys
      echConfigList.value = res.ech_config_list ?? ''
    }
    toast.success(t('access.inbounds.keygenSuccessToast'))
  } catch (err) {
    if (session !== formSessionId.value) return
    reportApiErrorToast(err)
  } finally {
    if (session === formSessionId.value) {
      keygenBusy.value = null
    }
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
  const effectiveSecurity = ib.security ?? 'none'
  const fingerprint = effectiveSecurity === 'none' ? '' : 'chrome'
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
    fingerprint,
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
  const ssMethodVal = password && isShadowsocks.value ? (protocolDraft.value.ss_method || null) : null
  const realityPriv = isReality.value ? (realityPrivateKey.value.trim() || null) : null
  const realitySid = isReality.value ? (realityShortId.value.trim() || null) : null
  const mldsaSeed = isReality.value ? (mldsa65Seed.value.trim() || null) : null
  const vlessEnc = isVless.value && vlessEncryption.value && generatedVlessEnc.value
    ? {
        encryption: generatedVlessEnc.value.encryption,
        decryption: generatedVlessEnc.value.decryption,
      }
    : null
  const wgPriv = isWireguard.value ? (wgPrivateKey.value.trim() || null) : null
  const echKeys = isTls.value ? (securityDraft.value.tls_ech_server_keys.trim() || null) : null

  if (!clientUuid && !password && !ssMethodVal && !realityPriv && !realitySid && !mldsaSeed && !vlessEnc && !wgPriv && !echKeys) {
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
    mldsa65_seed: mldsaSeed,
    ech_server_keys: echKeys,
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
      <InboundProtocolTab
        v-show="activeTab === 'protocol'"
        v-model:draft="protocolDraft"
        v-model:flow="flow"
        v-model:vless-encryption="vlessEncryption"
        v-model:fallback-parent="fallbackParent"
        v-model:generated-uuid="generatedUuid"
        v-model:generated-ss-password="generatedSsPassword"
        v-model:wg-private-key="wgPrivateKey"
        v-model:tunnel-listen="tunnelListen"
        v-model:tunnel-network="tunnelNetwork"
        v-model:tunnel-target="tunnelTarget"
        v-model:tunnel-target-port="tunnelTargetPort"
        v-model:tunnel-sources="tunnelSources"
        v-model:tun-namespace="tunNamespace"
        v-model:tun-interface="tunInterface"
        v-model:tun-gateway="tunGateway"
        v-model:tun-sources="tunSources"
        v-model:tun-destinations="tunDestinations"
        :protocol="protocol"
        :protocol-options="protocolOptions"
        :protocol-cap="currentProtocolCap"
        :supports-vless-flow="supportsVlessFlow"
        :needs-fallback-parent="needsFallbackParent"
        :fallback-parent-options="fallbackParentOptions"
        :keygen-busy="keygenBusy"
        :generated-vless-enc="generatedVlessEnc"
        :wg-public-key="wgPublicKey"
        @update:protocol="onProtocolChange"
        @keygen="runKeygen"
      />

      <!-- Tab 3: Transport -->
      <InboundTransportTab
        v-show="activeTab === 'transport'"
        v-model:draft="transportDraft"
        v-model:path="path"
        v-model:xhttp-mode="xhttpMode"
        v-model:uds-socket="udsSocket"
        :transport="transport"
        :transport-options="transportOptions"
        :is-shared-https="isSharedHttps"
        :needs-path="needsPath"
        :supports-sockopt="supportsSockopt"
        @update:transport="onTransportChange"
      />

      <!-- Tab 4: Security -->
      <InboundSecurityTab
        v-show="activeTab === 'security'"
        v-model:draft="securityDraft"
        v-model:xver="xver"
        v-model:reality-target="realityTarget"
        v-model:reality-server-names="realityServerNames"
        v-model:reality-private-key="realityPrivateKey"
        v-model:reality-short-id="realityShortId"
        v-model:mldsa65-seed="mldsa65Seed"
        :security="security"
        :security-options="securityOptions"
        :overview-domain="overview.domain"
        :keygen-busy="keygenBusy"
        :reality-public-key="realityPublicKey"
        :mldsa65-verify="mldsa65Verify"
        :ech-config-list="echConfigList"
        @update:security="onSecurityChange"
        @keygen="runKeygen"
      />

      <!-- Tab 5: Sniffing -->
      <div v-show="activeTab === 'sniffing'" class="nc-tab-pane">
        <DkBanner
          v-if="!supportsSniffing"
          tone="info"
          :title="t('access.inbounds.sniffingNotSupported')"
        />

        <template v-else>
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

            <DkSwitch
              v-model="sniffingMetadataOnly"
              justify="between"
              :label="t('access.inbounds.sniffingMetadataOnlyLabel')"
              :description="t('access.inbounds.sniffingMetadataOnlyDesc')"
            />

            <DkField
              v-model="sniffingDomainsExcluded"
              type="textarea"
              :rows="2"
              :label="t('access.inbounds.sniffingDomainsExcludedLabel')"
              :placeholder="t('access.inbounds.sniffingDomainsExcludedPlaceholder')"
            />

            <DkField
              v-model="sniffingIpsExcluded"
              type="textarea"
              :rows="2"
              :label="t('access.inbounds.sniffingIpsExcludedLabel')"
              :placeholder="t('access.inbounds.sniffingIpsExcludedPlaceholder')"
            />
          </template>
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
.nc-muted {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
