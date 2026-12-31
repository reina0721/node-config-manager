<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { useAuth } from '~/platform/auth'
import {
  reportApiErrorToast,
  useJobTracker,
  useRouteQueryState,
  useScopedQuery,
} from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkCodeBlock,
  DkField,
  DkIconButton,
  DkKeyValue,
  DkSelect,
  DkSettingGroup,
  DkSettingRow,
  DkStickyActionBar,
  DkSwitch,
  DkTabs,
  DkText,
  DkTonalRow,
  DkWorkPage,
  useToast,
  type DkSelectOption,
  type DkTabItem,
} from '~/ui'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  applyXrayConfig,
  fetchCatalogueOverviewForSystem,
  fetchNodeConfigForXray,
  fetchXraySnapshot,
  previewXrayConfig,
  runDiagnosticAction,
  type SafeAdminActionResult,
  type Upstream,
  type XrayDnsConfig,
  type XrayDnsQueryStrategy,
  type XrayDnsServer,
  type XrayDomainMatcher,
  type XrayDomainStrategy,
  type XrayFakeDnsConfig,
  type XrayFakeDnsPool,
  type XrayLogConfig,
  type XrayLogLevel,
  type XrayMaskAddress,
  type XrayObservatoryConfig,
  type XrayPolicyConfig,
  type XrayRuntimeConfig,
} from '../../api/systemApi.ts'

type XrayWorkbenchTab = 'basic' | 'dns' | 'balancers' | 'json'
type XraySlice =
  | 'complete'
  | 'inbounds'
  | 'outbounds'
  | 'routing'
  | 'dns'
  | 'fakedns'
  | 'observatory'
  | 'policy'

type MaskAddressOption = 'none' | XrayMaskAddress

interface DnsServerDraft {
  id: string
  address: string
  port: string
  timeout_ms: string
  domainsText: string
  expectIpsText: string
  unexpectedIpsText: string
  skip_fallback: boolean
  final_query: boolean
}

interface HostEntryDraft {
  id: string
  domain: string
  target: string
}

interface FakeDnsPoolDraft {
  id: string
  ip_pool: string
  pool_size: string
}

interface BalancerPoolItem {
  id: string
  upstream: Upstream
  memberLabels: string[]
}

const { t } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const auth = useAuth()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

function tXray(key: string, params?: Record<string, string | number>): string {
  return t(`infra.xray.${key}`, params)
}

function tSysXray(key: string, params?: Record<string, string | number>): string {
  return t(`system.xray.${key}`, params)
}

function nextId(): string {
  return Math.random().toString(36).slice(2, 10)
}

function parseOptionalInt(raw: string, min = 0): number | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const num = Number(trimmed)
  if (!Number.isInteger(num) || num < min) return null
  return num
}

function splitList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map(v => v.trim())
    .filter(Boolean)
}

const activeTab = useRouteQueryState<XrayWorkbenchTab>('tab', 'basic', {
  allowed: ['basic', 'dns', 'balancers', 'json'],
})

const activeSlice = ref<XraySlice>('complete')

const xrayQuery = useScopedQuery({
  queryKey: ['nodectl', 'xray'],
  queryFn: fetchXraySnapshot,
})

const configQuery = useScopedQuery({
  queryKey: ['nodectl', 'config'],
  queryFn: fetchNodeConfigForXray,
})

const catalogueQuery = useScopedQuery({
  queryKey: ['nodectl', 'catalogue', 'overview'],
  queryFn: fetchCatalogueOverviewForSystem,
})

let disposed = false
const offLock = auth.onStepUpLocked(() => {
  void xrayQuery.refetch()
})
onBeforeUnmount(() => {
  disposed = true
  offLock()
})

const logRoot = computed(() => configQuery.data.value?.config.runtime.log_root || '/var/log')

// Active balancer pools from /catalogue/overview (read-only, navigable to /traffic/egress)
const activeBalancers = computed<BalancerPoolItem[]>(() => {
  const upstreams = catalogueQuery.data.value?.catalogue.upstreams
  if (!upstreams) return []
  const items: BalancerPoolItem[] = []
  for (const [id, upstream] of Object.entries(upstreams)) {
    if (upstream.protocol !== 'round-robin' && upstream.protocol !== 'least-ping') {
      continue
    }
    const memberLabels = (upstream.members ?? []).map(memberId => {
      const target = upstreams[memberId]
      return target?.name || memberId
    })
    items.push({ id, upstream, memberLabels })
  }
  return items.toSorted((a, b) => a.upstream.name.localeCompare(b.upstream.name))
})

// Editable draft state for Config.xray
// Log section
const logLevel = ref<XrayLogLevel>('warning')
const logAccess = ref('')
const logError = ref('')
const logDnsLog = ref(false)
const logMaskAddress = ref<MaskAddressOption>('none')

// Policy section
const policyHandshake = ref('')
const policyConnIdle = ref('')
const policyUplinkOnly = ref('')
const policyDownlinkOnly = ref('')
const policyBufferSize = ref('')
const policyStatsInboundUplink = ref(true)
const policyStatsInboundDownlink = ref(true)
const policyStatsOutboundUplink = ref(true)
const policyStatsOutboundDownlink = ref(true)

// Routing defaults & global stats
const domainStrategy = ref<XrayDomainStrategy>('IPIfNonMatch')
const domainMatcher = ref<XrayDomainMatcher>('hybrid')
const statsEnabled = ref(true)

// DNS section
const dnsEnabled = ref(false)
const dnsQueryStrategy = ref<XrayDnsQueryStrategy>('UseIP')
const dnsDisableCache = ref(false)
const dnsDisableFallback = ref(false)
const dnsDisableFallbackIfMatch = ref(false)
const dnsTag = ref('')
const dnsClientIp = ref('')
const dnsEnableParallelQuery = ref(false)
const dnsUseSystemHosts = ref(false)
const dnsServeStale = ref(false)
const dnsServeExpiredTtl = ref('')
const dnsServers = ref<DnsServerDraft[]>([])
const dnsHosts = ref<HostEntryDraft[]>([])

// FakeDNS section
const fakednsEnabled = ref(false)
const fakednsPools = ref<FakeDnsPoolDraft[]>([])

// Observatory section
const observatoryProbeUrl = ref('')
const observatoryProbeInterval = ref('')
const observatoryEnableConcurrency = ref(false)

const baselineJson = ref('')

function defaultXrayConfig(raw?: XrayRuntimeConfig | null): XrayRuntimeConfig {
  return {
    log_level: raw?.log_level ?? 'warning',
    domain_strategy: raw?.domain_strategy ?? 'IPIfNonMatch',
    domain_matcher: raw?.domain_matcher ?? 'hybrid',
    stats_enabled: raw?.stats_enabled ?? true,
    dns: raw?.dns ?? null,
    log: raw?.log ?? null,
    policy: raw?.policy ?? null,
    fakedns: raw?.fakedns ?? null,
    observatory: raw?.observatory ?? null,
  }
}

function hydrateDraft(raw?: XrayRuntimeConfig | null) {
  const cfg = defaultXrayConfig(raw)

  // Log
  logLevel.value = cfg.log?.loglevel ?? cfg.log_level
  logAccess.value = cfg.log?.access ?? ''
  logError.value = cfg.log?.error ?? ''
  logDnsLog.value = Boolean(cfg.log?.dns_log)
  logMaskAddress.value = cfg.log?.mask_address ?? 'none'

  // Policy
  const pol = cfg.policy
  policyHandshake.value = pol?.handshake != null ? String(pol.handshake) : ''
  policyConnIdle.value = pol?.conn_idle != null ? String(pol.conn_idle) : ''
  policyUplinkOnly.value = pol?.uplink_only != null ? String(pol.uplink_only) : ''
  policyDownlinkOnly.value = pol?.downlink_only != null ? String(pol.downlink_only) : ''
  policyBufferSize.value = pol?.buffer_size != null ? String(pol.buffer_size) : ''
  policyStatsInboundUplink.value = pol?.stats_inbound_uplink ?? true
  policyStatsInboundDownlink.value = pol?.stats_inbound_downlink ?? true
  policyStatsOutboundUplink.value = pol?.stats_outbound_uplink ?? true
  policyStatsOutboundDownlink.value = pol?.stats_outbound_downlink ?? true

  // Routing & stats
  domainStrategy.value = cfg.domain_strategy
  domainMatcher.value = cfg.domain_matcher
  statsEnabled.value = cfg.stats_enabled

  // DNS
  const dns = cfg.dns
  dnsEnabled.value = Boolean(dns?.enabled)
  dnsQueryStrategy.value = dns?.query_strategy ?? 'UseIP'
  dnsDisableCache.value = Boolean(dns?.disable_cache)
  dnsDisableFallback.value = Boolean(dns?.disable_fallback)
  dnsDisableFallbackIfMatch.value = Boolean(dns?.disable_fallback_if_match)
  dnsTag.value = dns?.tag ?? ''
  dnsClientIp.value = dns?.client_ip ?? ''
  dnsEnableParallelQuery.value = Boolean(dns?.enable_parallel_query)
  dnsUseSystemHosts.value = Boolean(dns?.use_system_hosts)
  dnsServeStale.value = Boolean(dns?.serve_stale)
  dnsServeExpiredTtl.value = dns?.serve_expired_ttl != null ? String(dns.serve_expired_ttl) : ''
  dnsServers.value = (dns?.servers ?? []).map(s => ({
    id: nextId(),
    address: s.address,
    port: s.port != null ? String(s.port) : '',
    timeout_ms: s.timeout_ms != null ? String(s.timeout_ms) : '',
    domainsText: (s.domains ?? []).join(', '),
    expectIpsText: (s.expect_ips ?? []).join(', '),
    unexpectedIpsText: (s.unexpected_ips ?? []).join(', '),
    skip_fallback: Boolean(s.skip_fallback),
    final_query: Boolean(s.final_query),
  }))
  dnsHosts.value = Object.entries(dns?.hosts ?? {}).map(([domain, target]) => ({
    id: nextId(),
    domain,
    target,
  }))

  // FakeDNS
  const fd = cfg.fakedns
  fakednsEnabled.value = Boolean(fd?.enabled)
  fakednsPools.value = (fd?.pools ?? []).map(p => ({
    id: nextId(),
    ip_pool: p.ip_pool,
    pool_size: String(p.pool_size),
  }))

  // Observatory
  const obs = cfg.observatory
  observatoryProbeUrl.value = obs?.probe_url ?? ''
  observatoryProbeInterval.value = obs?.probe_interval ?? ''
  observatoryEnableConcurrency.value = Boolean(obs?.enable_concurrency)

  baselineJson.value = JSON.stringify(buildXrayConfig())
}

function buildXrayConfig(): XrayRuntimeConfig {
  // Log
  const accessTrim = logAccess.value.trim()
  const errorTrim = logError.value.trim()
  const hasLogPayload =
    Boolean(accessTrim)
    || Boolean(errorTrim)
    || logDnsLog.value
    || logMaskAddress.value !== 'none'

  const log: XrayLogConfig | null = hasLogPayload
    ? {
        loglevel: logLevel.value,
        access: accessTrim || null,
        error: errorTrim || null,
        dns_log: logDnsLog.value,
        mask_address: logMaskAddress.value === 'none' ? null : logMaskAddress.value,
      }
    : null

  // Policy
  const handshake = parseOptionalInt(policyHandshake.value, 0)
  const conn_idle = parseOptionalInt(policyConnIdle.value, 0)
  const uplink_only = parseOptionalInt(policyUplinkOnly.value, 0)
  const downlink_only = parseOptionalInt(policyDownlinkOnly.value, 0)
  const buffer_size = parseOptionalInt(policyBufferSize.value, 0)
  const hasPolicyPayload =
    handshake !== null
    || conn_idle !== null
    || uplink_only !== null
    || downlink_only !== null
    || buffer_size !== null
    || !policyStatsInboundUplink.value
    || !policyStatsInboundDownlink.value
    || !policyStatsOutboundUplink.value
    || !policyStatsOutboundDownlink.value

  const policy: XrayPolicyConfig | null = hasPolicyPayload
    ? {
        handshake,
        conn_idle,
        uplink_only,
        downlink_only,
        buffer_size,
        stats_inbound_uplink: policyStatsInboundUplink.value,
        stats_inbound_downlink: policyStatsInboundDownlink.value,
        stats_outbound_uplink: policyStatsOutboundUplink.value,
        stats_outbound_downlink: policyStatsOutboundDownlink.value,
      }
    : null

  // DNS
  const servers: XrayDnsServer[] = []
  for (const s of dnsServers.value) {
    const address = s.address.trim()
    if (!address) continue
    servers.push({
      address,
      port: parseOptionalInt(s.port, 1),
      timeout_ms: parseOptionalInt(s.timeout_ms, 1),
      domains: splitList(s.domainsText),
      expect_ips: splitList(s.expectIpsText),
      unexpected_ips: splitList(s.unexpectedIpsText),
      skip_fallback: s.skip_fallback,
      final_query: s.final_query,
    })
  }

  const hosts: Record<string, string> = {}
  for (const row of dnsHosts.value) {
    const k = row.domain.trim()
    const v = row.target.trim()
    if (k && v) {
      hosts[k] = v
    }
  }

  const serveExpiredTtl = parseOptionalInt(dnsServeExpiredTtl.value, 0)
  const clientIpTrim = dnsClientIp.value.trim()
  const tagTrim = dnsTag.value.trim()

  const hasDnsPayload =
    dnsEnabled.value
    || dnsQueryStrategy.value !== 'UseIP'
    || servers.length > 0
    || Object.keys(hosts).length > 0
    || dnsDisableCache.value
    || dnsDisableFallback.value
    || dnsDisableFallbackIfMatch.value
    || Boolean(tagTrim)
    || Boolean(clientIpTrim)
    || dnsEnableParallelQuery.value
    || dnsUseSystemHosts.value
    || dnsServeStale.value
    || serveExpiredTtl !== null

  const dns: XrayDnsConfig | null = hasDnsPayload
    ? {
        enabled: dnsEnabled.value,
        query_strategy: dnsQueryStrategy.value,
        disable_cache: dnsDisableCache.value,
        disable_fallback: dnsDisableFallback.value,
        disable_fallback_if_match: dnsDisableFallbackIfMatch.value,
        tag: tagTrim || null,
        client_ip: clientIpTrim || null,
        enable_parallel_query: dnsEnableParallelQuery.value,
        use_system_hosts: dnsUseSystemHosts.value,
        serve_stale: dnsServeStale.value,
        serve_expired_ttl: serveExpiredTtl,
        servers,
        hosts,
      }
    : null

  // FakeDNS
  const pools: XrayFakeDnsPool[] = []
  for (const p of fakednsPools.value) {
    const ip_pool = p.ip_pool.trim()
    if (!ip_pool) continue
    const pool_size = parseOptionalInt(p.pool_size, 1) ?? 65535
    pools.push({ ip_pool, pool_size })
  }
  const hasFakeDnsPayload = fakednsEnabled.value || pools.length > 0
  const fakedns: XrayFakeDnsConfig | null = hasFakeDnsPayload
    ? {
        enabled: fakednsEnabled.value,
        pools,
      }
    : null

  // Observatory
  const probeUrlTrim = observatoryProbeUrl.value.trim()
  const probeIntervalTrim = observatoryProbeInterval.value.trim()
  const hasObservatoryPayload =
    Boolean(probeUrlTrim)
    || Boolean(probeIntervalTrim)
    || observatoryEnableConcurrency.value

  const observatory: XrayObservatoryConfig | null = hasObservatoryPayload
    ? {
        probe_url: probeUrlTrim || null,
        probe_interval: probeIntervalTrim || null,
        enable_concurrency: observatoryEnableConcurrency.value,
      }
    : null

  return {
    log_level: logLevel.value,
    domain_strategy: domainStrategy.value,
    domain_matcher: domainMatcher.value,
    stats_enabled: statsEnabled.value,
    dns,
    log,
    policy,
    fakedns,
    observatory,
  }
}

const isDirty = computed(() => {
  if (!baselineJson.value) return false
  return JSON.stringify(buildXrayConfig()) !== baselineJson.value
})

watch(
  () => configQuery.data.value,
  val => {
    if (!val) return
    if (baselineJson.value && isDirty.value) return
    hydrateDraft(val.config.xray ?? null)
  },
  { immediate: true },
)

function resetDraft() {
  hydrateDraft(configQuery.data.value?.config.xray ?? null)
}

const saving = ref(false)

async function saveXrayConfig() {
  const baseCfg = configQuery.data.value?.config
  if (!baseCfg) return
  saving.value = true
  try {
    const nextXray = buildXrayConfig()
    const candidate = {
      ...baseCfg,
      xray: nextXray,
    }
    const preview = await previewXrayConfig({ config: candidate })
    if (disposed) return
    const task = await applyXrayConfig({
      plan: preview.plan,
      confirm: preview.plan,
    })
    if (disposed) return
    toast.success(tXray('saveSubmitted'))
    const status = await jobTracker.pollJob(task.job, 1000, 120)
    if (disposed) return
    if (status.ok === false) {
      toast.error(tXray('saveFailed'), status.message || status.error || undefined)
    } else {
      baselineJson.value = JSON.stringify(nextXray)
      toast.success(tXray('saveApplied'))
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'xray'] }),
        queryClient.invalidateQueries({ queryKey: ['nodectl', 'catalogue', 'overview'] }),
      ])
    }
  } catch (err) {
    if (!disposed) {
      reportApiErrorToast(err)
    }
  } finally {
    if (!disposed) {
      saving.value = false
    }
  }
}

// Xray config test diagnostic action
const testingXray = ref(false)
const diagResult = ref<SafeAdminActionResult | null>(null)

async function runXrayConfigTest() {
  testingXray.value = true
  try {
    const res = await runDiagnosticAction({ action: 'xray_config_test' })
    if (disposed) return
    diagResult.value = res
    if (res.ok) {
      toast.success(tXray('testPassToast'))
    } else {
      toast.error(tXray('testFailToast'), res.summary || undefined)
    }
  } catch (err) {
    if (!disposed) {
      reportApiErrorToast(err)
    }
  } finally {
    if (!disposed) {
      testingXray.value = false
    }
  }
}

// Select options
const logLevelOptions: DkSelectOption[] = [
  { value: 'debug', label: 'debug' },
  { value: 'info', label: 'info' },
  { value: 'warning', label: 'warning' },
  { value: 'error', label: 'error' },
  { value: 'none', label: 'none' },
]

const maskAddressOptions = computed<DkSelectOption[]>(() => [
  { value: 'none', label: tSysXray('maskNone') },
  { value: 'quarter', label: tSysXray('maskQuarter') },
  { value: 'half', label: tSysXray('maskHalf') },
  { value: 'full', label: tSysXray('maskFull') },
])

const domainStrategyOptions: DkSelectOption[] = [
  { value: 'AsIs', label: 'AsIs' },
  { value: 'IPIfNonMatch', label: 'IPIfNonMatch' },
  { value: 'IPOnDemand', label: 'IPOnDemand' },
]

const domainMatcherOptions: DkSelectOption[] = [
  { value: 'hybrid', label: 'hybrid' },
  { value: 'linear', label: 'linear' },
]

const dnsQueryStrategyOptions: DkSelectOption[] = [
  { value: 'UseIP', label: 'UseIP' },
  { value: 'UseIPv4', label: 'UseIPv4' },
  { value: 'UseIPv6', label: 'UseIPv6' },
  { value: 'UseSystem', label: 'UseSystem' },
]

function addDnsServer(presetAddress = '') {
  dnsServers.value = [
    ...dnsServers.value,
    {
      id: nextId(),
      address: presetAddress,
      port: '',
      timeout_ms: '',
      domainsText: '',
      expectIpsText: '',
      unexpectedIpsText: '',
      skip_fallback: false,
      final_query: false,
    },
  ]
}

function removeDnsServer(id: string) {
  dnsServers.value = dnsServers.value.filter(s => s.id !== id)
}

function addHostEntry() {
  dnsHosts.value = [...dnsHosts.value, { id: nextId(), domain: '', target: '' }]
}

function removeHostEntry(id: string) {
  dnsHosts.value = dnsHosts.value.filter(h => h.id !== id)
}

function addFakeDnsPool() {
  if (fakednsPools.value.length >= 8) return
  fakednsPools.value = [
    ...fakednsPools.value,
    {
      id: nextId(),
      ip_pool: fakednsPools.value.length === 0 ? '198.18.0.0/15' : 'fc00::/18',
      pool_size: '65535',
    },
  ]
}

function removeFakeDnsPool(id: string) {
  fakednsPools.value = fakednsPools.value.filter(p => p.id !== id)
}

// Workbench tabs (4 tabs: basic, dns, balancers, json)
const workbenchTabs = computed<DkTabItem[]>(() => [
  { id: 'basic', label: tXray('tabBasic'), icon: 'sliders' },
  {
    id: 'dns',
    label: tXray('tabDns'),
    icon: 'globe',
    badge: dnsEnabled.value ? t('system.common.enabled') : undefined,
  },
  {
    id: 'balancers',
    label: tSysXray('tabBalancers'),
    icon: 'scale',
    badge: activeBalancers.value.length || undefined,
  },
  { id: 'json', label: tXray('tabJson'), icon: 'code' },
])

// JSON Slice Inspector (8 slices)
const rawConfig = computed<Record<string, unknown> | null>(() => {
  const cfg = xrayQuery.data.value?.configuration
  if (cfg && typeof cfg === 'object' && !Array.isArray(cfg)) {
    return cfg as Record<string, unknown>
  }
  return null
})

const inboundsCount = computed(() => {
  const list = rawConfig.value?.inbounds
  return Array.isArray(list) ? list.length : 0
})

const outboundsCount = computed(() => {
  const list = rawConfig.value?.outbounds
  return Array.isArray(list) ? list.length : 0
})

const rulesCount = computed(() => {
  const routing = rawConfig.value?.routing as { rules?: unknown } | undefined
  return Array.isArray(routing?.rules) ? routing.rules.length : 0
})

const hasDnsSlice = computed(() => Boolean(rawConfig.value?.dns))
const hasFakeDnsSlice = computed(() => {
  const fd = rawConfig.value?.fakedns
  return Array.isArray(fd) ? fd.length > 0 : Boolean(fd)
})
const hasObservatorySlice = computed(() => Boolean(rawConfig.value?.observatory))
const hasPolicySlice = computed(() => Boolean(rawConfig.value?.policy))

const sliceTabs = computed<DkTabItem[]>(() => [
  { id: 'complete', label: tXray('sliceComplete'), icon: 'code' },
  { id: 'inbounds', label: tXray('sliceInbounds'), icon: 'cable', badge: inboundsCount.value || undefined },
  { id: 'outbounds', label: tXray('sliceOutbounds'), icon: 'waypoints', badge: outboundsCount.value || undefined },
  { id: 'routing', label: tXray('sliceRouting'), icon: 'git-branch', badge: rulesCount.value || undefined },
  { id: 'dns', label: tXray('sliceDns'), icon: 'globe', badge: hasDnsSlice.value ? t('system.common.enabled') : undefined },
  { id: 'fakedns', label: tSysXray('sliceFakedns'), icon: 'layers', badge: hasFakeDnsSlice.value ? t('system.common.enabled') : undefined },
  { id: 'observatory', label: tSysXray('sliceObservatory'), icon: 'radar', badge: hasObservatorySlice.value ? t('system.common.enabled') : undefined },
  { id: 'policy', label: tSysXray('slicePolicy'), icon: 'shield-check', badge: hasPolicySlice.value ? t('system.common.enabled') : undefined },
])

const slicedData = computed<unknown>(() => {
  const cfg = rawConfig.value
  if (!cfg) return null
  if (activeSlice.value === 'inbounds') return cfg.inbounds ?? []
  if (activeSlice.value === 'outbounds') return cfg.outbounds ?? []
  if (activeSlice.value === 'routing') return cfg.routing ?? {}
  if (activeSlice.value === 'dns') return cfg.dns ?? {}
  if (activeSlice.value === 'fakedns') return cfg.fakedns ?? []
  if (activeSlice.value === 'observatory') return cfg.observatory ?? {}
  if (activeSlice.value === 'policy') return cfg.policy ?? {}
  return cfg
})

const formatted = computed(() =>
  slicedData.value !== null ? JSON.stringify(slicedData.value, null, 2) : '',
)

const contextualJump = computed<{ label: string; to: string; icon: string } | null>(() => {
  if (activeSlice.value === 'inbounds') {
    return { label: tXray('jumpInbounds'), to: '/access/inbounds', icon: 'cable' }
  }
  if (activeSlice.value === 'outbounds') {
    return { label: tXray('jumpOutbounds'), to: '/traffic/egress', icon: 'waypoints' }
  }
  if (activeSlice.value === 'routing') {
    return { label: tXray('jumpRouting'), to: '/traffic/routing', icon: 'git-branch' }
  }
  return null
})

async function onUnlockPlaintext() {
  const ticket = await auth.promptStepUpUnlock()
  if (ticket) {
    await xrayQuery.refetch()
  }
}

async function copyConfig() {
  if (!formatted.value) return
  try {
    await navigator.clipboard.writeText(formatted.value)
    toast.success(t('system.xray.copiedToast'))
  } catch {
    toast.error(t('system.xray.copyFailedToast'))
  }
}

function downloadConfig() {
  if (!formatted.value) return
  const filename = activeSlice.value === 'complete'
    ? 'xray-config.json'
    : `xray-${activeSlice.value}.json`
  const blob = new Blob([formatted.value], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
  toast.success(tXray('downloadedToast', { filename }))
}

const advancedLogCount = computed(() =>
  (logAccess.value.trim() ? 1 : 0) + (logError.value.trim() ? 1 : 0),
)

const advancedPolicyCount = computed(() => {
  let count = 0
  if (policyUplinkOnly.value.trim()) count += 1
  if (policyDownlinkOnly.value.trim()) count += 1
  if (!policyStatsInboundUplink.value) count += 1
  if (!policyStatsInboundDownlink.value) count += 1
  if (!policyStatsOutboundUplink.value) count += 1
  if (!policyStatsOutboundDownlink.value) count += 1
  return count
})

const advancedDnsCount = computed(() => {
  let count = 0
  if (dnsDisableFallbackIfMatch.value) count += 1
  if (dnsEnableParallelQuery.value) count += 1
  if (dnsUseSystemHosts.value) count += 1
  if (dnsServeStale.value) count += 1
  if (dnsServeExpiredTtl.value.trim()) count += 1
  if (dnsClientIp.value.trim()) count += 1
  if (dnsTag.value.trim()) count += 1
  return count
})

function refreshAll() {
  void xrayQuery.refetch()
  void configQuery.refetch()
  void catalogueQuery.refetch()
}
</script>

<template>
  <DkWorkPage wide :title="tSysXray('title')" :description="tSysXray('description')">
    <template #actions>
      <DkButton
        variant="tonal"
        size="sm"
        icon="check-circle"
        :loading="testingXray"
        @click="runXrayConfigTest"
      >
        {{ tXray('testConfigAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        size="sm"
        icon="refresh-cw"
        :loading="xrayQuery.isFetching.value || configQuery.isFetching.value || catalogueQuery.isFetching.value"
        @click="refreshAll"
      >
        {{ t('system.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="(xrayQuery.isPending.value && configQuery.isPending.value)"
      :has-data="Boolean(xrayQuery.data.value || configQuery.data.value)"
      :resolved="xrayQuery.isSuccess.value || configQuery.isSuccess.value"
      :error="xrayQuery.error.value ?? configQuery.error.value"
      skeleton-variant="detail"
      show-progress
      @retry="refreshAll"
    >
      <div class="nc-xray-workbench">
        <DkBanner
          v-if="diagResult"
          :tone="diagResult.ok ? 'success' : 'danger'"
          :title="diagResult.ok ? tXray('testPassToast') : tXray('testFailToast')"
          :description="diagResult.summary || diagResult.stderr || diagResult.stdout || undefined"
        />

        <DkTabs
          :model-value="activeTab"
          :items="workbenchTabs"
          :label="tXray('workbenchTabsLabel')"
          @update:model-value="v => { activeTab = v as XrayWorkbenchTab }"
        />

        <!-- TAB 1: BASIC RUNTIME CONFIG (Log, Policy, Routing) -->
        <template v-if="activeTab === 'basic'">
          <DkSettingGroup v-if="xrayQuery.data.value" icon="cpu" :title="t('system.xray.summaryTitle')">
            <template #badge>
              <DkBadge :tone="xrayQuery.data.value.encrypted ? 'info' : 'success'" size="sm">
                {{ xrayQuery.data.value.encrypted ? t('system.xray.encryptedBadge') : t('system.xray.standardBadge') }}
              </DkBadge>
            </template>
            <template #actions>
              <div class="nc-xray-jumps">
                <DkButton variant="tonal" size="sm" icon="cable" @click="router.push('/access/inbounds')">
                  {{ tXray('jumpInbounds') }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="waypoints" @click="router.push('/traffic/egress')">
                  {{ tXray('jumpOutbounds') }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="git-branch" @click="router.push('/traffic/routing')">
                  {{ tXray('jumpRouting') }}
                </DkButton>
              </div>
            </template>
            <DkKeyValue
              :columns="3"
              :items="[
                { key: 'release', label: t('system.xray.release'), value: xrayQuery.data.value.release, mono: true },
                { key: 'routing', label: t('system.xray.managedRouting'), value: xrayQuery.data.value.managed_routing ? t('system.common.enabled') : t('system.xray.defaultRouting') },
                { key: 'browser', label: t('system.xray.browserAccess'), value: xrayQuery.data.value.browser_access ? t('system.common.enabled') : t('system.common.disabled') },
              ]"
            />
          </DkSettingGroup>

          <!-- Log section (XrayLogConfig) -->
          <DkSettingGroup
            icon="file-text"
            :title="tSysXray('logSectionTitle')"
            :description="tSysXray('logSectionDesc')"
          >
            <DkSettingRow :title="tXray('logLevelLabel')" :description="tXray('logLevelDesc')">
              <DkSelect
                v-model="logLevel"
                :options="logLevelOptions"
                :aria-label="tXray('logLevelLabel')"
              />
            </DkSettingRow>

            <DkSettingRow
              :title="tSysXray('logMaskAddressLabel')"
              :description="tSysXray('logMaskAddressDesc')"
            >
              <DkSelect
                :model-value="logMaskAddress"
                :options="maskAddressOptions"
                :aria-label="tSysXray('logMaskAddressLabel')"
                @update:model-value="v => { logMaskAddress = v as MaskAddressOption }"
              />
            </DkSettingRow>

            <DkSettingRow
              :title="tSysXray('logDnsLogLabel')"
              :description="tSysXray('logDnsLogDesc')"
            >
              <DkSwitch
                v-model="logDnsLog"
                :aria-label="tSysXray('logDnsLogLabel')"
              />
            </DkSettingRow>

            <details class="nc-advanced-disclosure">
              <summary class="nc-advanced-disclosure__summary">
                <span>{{ tSysXray('advancedLogPaths') }}</span>
                <DkBadge v-if="advancedLogCount > 0" tone="info" size="sm">
                  {{ advancedLogCount }}
                </DkBadge>
              </summary>
              <div class="nc-advanced-disclosure__body">
                <DkSettingRow
                  :title="tSysXray('logAccessLabel')"
                  :description="tSysXray('logAccessDesc', { logRoot })"
                >
                  <DkField
                    v-model="logAccess"
                    :placeholder="`${logRoot}/xray/access.log`"
                    autocomplete="off"
                  />
                </DkSettingRow>

                <DkSettingRow
                  :title="tSysXray('logErrorLabel')"
                  :description="tSysXray('logErrorDesc', { logRoot })"
                >
                  <DkField
                    v-model="logError"
                    :placeholder="`${logRoot}/xray/error.log`"
                    autocomplete="off"
                  />
                </DkSettingRow>
              </div>
            </details>
          </DkSettingGroup>

          <!-- Policy section (XrayPolicyConfig) -->
          <DkSettingGroup
            icon="shield-check"
            :title="tSysXray('policySectionTitle')"
            :description="tSysXray('policySectionDesc')"
          >
            <DkSettingRow
              :title="tSysXray('policyHandshakeLabel')"
              :description="tSysXray('policyHandshakeDesc')"
            >
              <DkField v-model="policyHandshake" type="number" placeholder="4" />
            </DkSettingRow>

            <DkSettingRow
              :title="tSysXray('policyConnIdleLabel')"
              :description="tSysXray('policyConnIdleDesc')"
            >
              <DkField v-model="policyConnIdle" type="number" placeholder="300" />
            </DkSettingRow>

            <DkSettingRow
              :title="tSysXray('policyBufferSizeLabel')"
              :description="tSysXray('policyBufferSizeDesc')"
            >
              <DkField v-model="policyBufferSize" type="number" placeholder="4" />
            </DkSettingRow>

            <details class="nc-advanced-disclosure">
              <summary class="nc-advanced-disclosure__summary">
                <span>{{ tSysXray('advancedPolicyKnobs') }}</span>
                <DkBadge v-if="advancedPolicyCount > 0" tone="info" size="sm">
                  {{ advancedPolicyCount }}
                </DkBadge>
              </summary>
              <div class="nc-advanced-disclosure__body">
                <DkSettingRow
                  :title="tSysXray('policyUplinkOnlyLabel')"
                  :description="tSysXray('policyUplinkOnlyDesc')"
                >
                  <DkField v-model="policyUplinkOnly" type="number" placeholder="2" />
                </DkSettingRow>

                <DkSettingRow
                  :title="tSysXray('policyDownlinkOnlyLabel')"
                  :description="tSysXray('policyDownlinkOnlyDesc')"
                >
                  <DkField v-model="policyDownlinkOnly" type="number" placeholder="5" />
                </DkSettingRow>

                <DkSettingRow :title="tSysXray('policyStatsInboundUplink')">
                  <DkSwitch
                    v-model="policyStatsInboundUplink"
                    :aria-label="tSysXray('policyStatsInboundUplink')"
                  />
                </DkSettingRow>

                <DkSettingRow :title="tSysXray('policyStatsInboundDownlink')">
                  <DkSwitch
                    v-model="policyStatsInboundDownlink"
                    :aria-label="tSysXray('policyStatsInboundDownlink')"
                  />
                </DkSettingRow>

                <DkSettingRow :title="tSysXray('policyStatsOutboundUplink')">
                  <DkSwitch
                    v-model="policyStatsOutboundUplink"
                    :aria-label="tSysXray('policyStatsOutboundUplink')"
                  />
                </DkSettingRow>

                <DkSettingRow :title="tSysXray('policyStatsOutboundDownlink')">
                  <DkSwitch
                    v-model="policyStatsOutboundDownlink"
                    :aria-label="tSysXray('policyStatsOutboundDownlink')"
                  />
                </DkSettingRow>
              </div>
            </details>
          </DkSettingGroup>

          <!-- Routing defaults & Global Stats -->
          <DkSettingGroup
            icon="sliders"
            :title="tSysXray('routingSectionTitle')"
            :description="tSysXray('routingSectionDesc')"
          >
            <DkSettingRow :title="tXray('domainStrategyLabel')" :description="tXray('domainStrategyDesc')">
              <DkSelect
                v-model="domainStrategy"
                :options="domainStrategyOptions"
                :aria-label="tXray('domainStrategyLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('domainMatcherLabel')" :description="tXray('domainMatcherDesc')">
              <DkSelect
                v-model="domainMatcher"
                :options="domainMatcherOptions"
                :aria-label="tXray('domainMatcherLabel')"
              />
            </DkSettingRow>

            <DkSettingRow :title="tXray('statsEnabledLabel')" :description="tXray('statsEnabledDesc')">
              <DkSwitch
                v-model="statsEnabled"
                :aria-label="tXray('statsEnabledLabel')"
              />
            </DkSettingRow>
          </DkSettingGroup>
        </template>

        <!-- TAB 2: XRAY DNS + FAKEDNS CONFIG -->
        <template v-else-if="activeTab === 'dns'">
          <DkSettingGroup
            icon="globe"
            :title="tXray('dnsTitle')"
            :description="tXray('dnsDesc')"
          >
            <template #badge>
              <DkBadge :tone="dnsEnabled ? 'success' : 'neutral'" size="sm">
                {{ dnsEnabled ? t('system.common.enabled') : t('system.common.disabled') }}
              </DkBadge>
            </template>

            <DkSettingRow :title="tXray('dnsEnabledLabel')" :description="tXray('dnsEnabledDesc')">
              <DkSwitch
                v-model="dnsEnabled"
                :aria-label="tXray('dnsEnabledLabel')"
              />
            </DkSettingRow>

            <div v-if="!dnsEnabled" class="nc-empty-box">
              <DkText variant="body" tone="muted">{{ tSysXray('dnsDisabledHint') }}</DkText>
            </div>

            <template v-else>
              <DkSettingRow :title="tXray('dnsQueryStrategyLabel')" :description="tXray('dnsQueryStrategyDesc')">
                <DkSelect
                  v-model="dnsQueryStrategy"
                  :options="dnsQueryStrategyOptions"
                  :aria-label="tXray('dnsQueryStrategyLabel')"
                />
              </DkSettingRow>

              <DkSettingRow :title="tXray('dnsDisableCacheLabel')">
                <DkSwitch
                  v-model="dnsDisableCache"
                  :aria-label="tXray('dnsDisableCacheLabel')"
                />
              </DkSettingRow>

              <DkSettingRow :title="tXray('dnsDisableFallbackLabel')">
                <DkSwitch
                  v-model="dnsDisableFallback"
                  :aria-label="tXray('dnsDisableFallbackLabel')"
                />
              </DkSettingRow>

              <details class="nc-advanced-disclosure">
                <summary class="nc-advanced-disclosure__summary">
                  <span>{{ tSysXray('advancedDnsKnobs') }}</span>
                  <DkBadge v-if="advancedDnsCount > 0" tone="info" size="sm">
                    {{ advancedDnsCount }}
                  </DkBadge>
                </summary>
                <div class="nc-advanced-disclosure__body">
                  <DkSettingRow :title="tXray('dnsDisableFallbackIfMatchLabel')">
                    <DkSwitch
                      v-model="dnsDisableFallbackIfMatch"
                      :aria-label="tXray('dnsDisableFallbackIfMatchLabel')"
                    />
                  </DkSettingRow>

                  <DkSettingRow
                    :title="tSysXray('dnsParallelQueryLabel')"
                    :description="tSysXray('dnsParallelQueryDesc')"
                  >
                    <DkSwitch
                      v-model="dnsEnableParallelQuery"
                      :aria-label="tSysXray('dnsParallelQueryLabel')"
                    />
                  </DkSettingRow>

                  <DkSettingRow
                    :title="tSysXray('dnsUseSystemHostsLabel')"
                    :description="tSysXray('dnsUseSystemHostsDesc')"
                  >
                    <DkSwitch
                      v-model="dnsUseSystemHosts"
                      :aria-label="tSysXray('dnsUseSystemHostsLabel')"
                    />
                  </DkSettingRow>

                  <DkSettingRow
                    :title="tSysXray('dnsServeStaleLabel')"
                    :description="tSysXray('dnsServeStaleDesc')"
                  >
                    <DkSwitch
                      v-model="dnsServeStale"
                      :aria-label="tSysXray('dnsServeStaleLabel')"
                    />
                  </DkSettingRow>

                  <DkSettingRow
                    :title="tSysXray('dnsServeExpiredTtlLabel')"
                    :description="tSysXray('dnsServeExpiredTtlDesc')"
                  >
                    <DkField
                      v-model="dnsServeExpiredTtl"
                      type="number"
                      placeholder="86400"
                    />
                  </DkSettingRow>

                  <DkSettingRow
                    :title="tSysXray('dnsClientIpLabel')"
                    :description="tSysXray('dnsClientIpDesc')"
                  >
                    <DkField
                      v-model="dnsClientIp"
                      placeholder="1.1.1.1"
                      autocomplete="off"
                    />
                  </DkSettingRow>

                  <DkSettingRow :title="tXray('dnsTagLabel')" :description="tXray('dnsTagDesc')">
                    <DkField
                      v-model="dnsTag"
                      placeholder="dns-in"
                      autocomplete="off"
                    />
                  </DkSettingRow>
                </div>
              </details>
            </template>
          </DkSettingGroup>

          <DkSettingGroup
            v-if="dnsEnabled"
            icon="server"
            :title="tXray('dnsServersTitle')"
            :description="tXray('dnsServersDesc')"
          >
            <template #actions>
              <div class="nc-xray-jumps">
                <DkButton variant="text" size="sm" @click="addDnsServer('https://1.1.1.1/dns-query')">
                  + Cloudflare DoH
                </DkButton>
                <DkButton variant="text" size="sm" @click="addDnsServer('https://8.8.8.8/dns-query')">
                  + Google DoH
                </DkButton>
                <DkButton variant="text" size="sm" @click="addDnsServer('https://9.9.9.9/dns-query')">
                  + Quad9 DoH
                </DkButton>
                <DkButton variant="text" size="sm" @click="addDnsServer('https://dns.adguard-dns.com/dns-query')">
                  + AdGuard DoH
                </DkButton>
                <DkButton variant="text" size="sm" @click="addDnsServer('223.5.5.5')">
                  + 223.5.5.5 (AliDNS)
                </DkButton>
                <DkButton variant="text" size="sm" @click="addDnsServer('119.29.29.29')">
                  + 119.29.29.29 (DNSPod)
                </DkButton>
                <DkButton variant="text" size="sm" @click="addDnsServer('localhost')">
                  + localhost
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="plus" @click="addDnsServer('')">
                  {{ tXray('addDnsServer') }}
                </DkButton>
              </div>
            </template>

            <div v-if="dnsServers.length === 0" class="nc-empty-box">
              <DkText variant="body" tone="muted">{{ tXray('dnsServersEmpty') }}</DkText>
            </div>

            <div v-else class="nc-dns-list">
              <div v-for="srv in dnsServers" :key="srv.id" class="nc-dns-card">
                <div class="nc-dns-grid">
                  <DkField
                    v-model="srv.address"
                    :label="tXray('dnsAddressLabel')"
                    placeholder="https://1.1.1.1/dns-query"
                  />
                  <DkField
                    v-model="srv.port"
                    type="number"
                    :label="tXray('dnsPortLabel')"
                    placeholder="53"
                  />
                  <DkField
                    v-model="srv.timeout_ms"
                    type="number"
                    :label="tSysXray('dnsTimeoutMsLabel')"
                    placeholder="4000"
                  />
                  <DkField
                    v-model="srv.domainsText"
                    :label="tXray('dnsDomainsLabel')"
                    placeholder="geosite:cn, example.com"
                  />
                  <DkField
                    v-model="srv.expectIpsText"
                    :label="tXray('dnsExpectIpsLabel')"
                    placeholder="geoip:cn"
                  />
                  <DkField
                    v-model="srv.unexpectedIpsText"
                    :label="tSysXray('dnsUnexpectedIpsLabel')"
                    placeholder="geoip:private"
                  />
                </div>
                <div class="nc-dns-card__foot">
                  <div class="nc-dns-switches">
                    <label class="nc-inline-switch">
                      <DkSwitch v-model="srv.skip_fallback" :aria-label="tXray('dnsSkipFallbackLabel')" />
                      <span>{{ tXray('dnsSkipFallbackLabel') }}</span>
                    </label>
                    <label class="nc-inline-switch">
                      <DkSwitch v-model="srv.final_query" :aria-label="tSysXray('dnsFinalQueryLabel')" />
                      <span>{{ tSysXray('dnsFinalQueryLabel') }}</span>
                    </label>
                  </div>
                  <DkIconButton
                    icon="trash-2"
                    size="sm"
                    :label="tXray('removeEntry')"
                    @click="removeDnsServer(srv.id)"
                  />
                </div>
              </div>
            </div>
          </DkSettingGroup>

          <DkSettingGroup
            v-if="dnsEnabled"
            icon="list"
            :title="tXray('dnsHostsTitle')"
            :description="tXray('dnsHostsDesc')"
          >
            <template #actions>
              <DkButton variant="tonal" size="sm" icon="plus" @click="addHostEntry">
                {{ tXray('addHostEntry') }}
              </DkButton>
            </template>

            <div v-if="dnsHosts.length === 0" class="nc-empty-box">
              <DkText variant="body" tone="muted">{{ tXray('dnsHostsEmpty') }}</DkText>
            </div>

            <div v-else class="nc-host-list">
              <div v-for="entry in dnsHosts" :key="entry.id" class="nc-host-row">
                <DkField
                  v-model="entry.domain"
                  :placeholder="tXray('dnsHostDomainPlaceholder')"
                />
                <DkField
                  v-model="entry.target"
                  :placeholder="tXray('dnsHostTargetPlaceholder')"
                />
                <DkIconButton
                  icon="trash-2"
                  size="sm"
                  :label="tXray('removeEntry')"
                  @click="removeHostEntry(entry.id)"
                />
              </div>
            </div>
          </DkSettingGroup>

          <!-- FakeDNS section (XrayFakeDnsConfig) -->
          <DkSettingGroup
            icon="layers"
            :title="tSysXray('fakednsTitle')"
            :description="tSysXray('fakednsDesc')"
          >
            <template #badge>
              <DkBadge :tone="fakednsEnabled ? 'success' : 'neutral'" size="sm">
                {{ fakednsEnabled ? t('system.common.enabled') : t('system.common.disabled') }}
              </DkBadge>
            </template>
            <template #actions>
              <DkButton
                variant="tonal"
                size="sm"
                icon="plus"
                :disabled="!fakednsEnabled || fakednsPools.length >= 8"
                @click="addFakeDnsPool"
              >
                {{ tSysXray('fakednsAddPool') }}
              </DkButton>
            </template>

            <DkSettingRow
              :title="tSysXray('fakednsEnabledLabel')"
              :description="tSysXray('fakednsEnabledDesc')"
            >
              <DkSwitch
                v-model="fakednsEnabled"
                :aria-label="tSysXray('fakednsEnabledLabel')"
              />
            </DkSettingRow>

            <div v-if="!fakednsEnabled" class="nc-empty-box">
              <DkText variant="body" tone="muted">{{ tSysXray('fakednsDisabledHint') }}</DkText>
            </div>

            <template v-else>
              <div v-if="fakednsPools.length === 0" class="nc-empty-box">
                <DkText variant="body" tone="muted">{{ tSysXray('fakednsEmpty') }}</DkText>
              </div>

              <div v-else class="nc-host-list">
                <div v-for="pool in fakednsPools" :key="pool.id" class="nc-host-row">
                  <DkField
                    v-model="pool.ip_pool"
                    :label="tSysXray('fakednsIpPoolLabel')"
                    placeholder="198.18.0.0/15"
                  />
                  <DkField
                    v-model="pool.pool_size"
                    type="number"
                    :label="tSysXray('fakednsPoolSizeLabel')"
                    placeholder="65535"
                  />
                  <DkIconButton
                    icon="trash-2"
                    size="sm"
                    :label="tXray('removeEntry')"
                    @click="removeFakeDnsPool(pool.id)"
                  />
                </div>
              </div>
            </template>
          </DkSettingGroup>
        </template>

        <!-- TAB 3: BALANCERS & OBSERVATORY -->
        <template v-else-if="activeTab === 'balancers'">
          <DkSettingGroup
            icon="radar"
            :title="tSysXray('observatoryTitle')"
            :description="tSysXray('observatoryDesc')"
          >
            <DkSettingRow
              :title="tSysXray('observatoryProbeUrlLabel')"
              :description="tSysXray('observatoryProbeUrlDesc')"
            >
              <DkField
                v-model="observatoryProbeUrl"
                placeholder="https://www.google.com/generate_204"
                autocomplete="off"
              />
            </DkSettingRow>

            <DkSettingRow
              :title="tSysXray('observatoryProbeIntervalLabel')"
              :description="tSysXray('observatoryProbeIntervalDesc')"
            >
              <DkField
                v-model="observatoryProbeInterval"
                placeholder="1m"
                autocomplete="off"
              />
            </DkSettingRow>

            <DkSettingRow
              :title="tSysXray('observatoryConcurrencyLabel')"
              :description="tSysXray('observatoryConcurrencyDesc')"
            >
              <DkSwitch
                v-model="observatoryEnableConcurrency"
                :aria-label="tSysXray('observatoryConcurrencyLabel')"
              />
            </DkSettingRow>
          </DkSettingGroup>

          <DkSettingGroup
            icon="scale"
            :title="tSysXray('balancersTitle')"
            :description="tSysXray('balancersDesc')"
          >
            <template #badge>
              <DkBadge :tone="activeBalancers.length > 0 ? 'info' : 'neutral'" size="sm">
                {{ activeBalancers.length }}
              </DkBadge>
            </template>
            <template #actions>
              <DkButton
                variant="tonal"
                size="sm"
                icon="waypoints"
                @click="router.push('/traffic/egress')"
              >
                {{ tSysXray('balancersManageAction') }}
              </DkButton>
            </template>

            <div v-if="activeBalancers.length === 0" class="nc-empty-box">
              <DkText variant="body" tone="muted">{{ tSysXray('balancersEmpty') }}</DkText>
            </div>

            <div v-else class="nc-balancer-list">
              <DkTonalRow
                v-for="item in activeBalancers"
                :key="item.id"
                :label="item.upstream.name"
                :description="item.memberLabels.length ? item.memberLabels.join(' · ') : tSysXray('balancersMembersCount', { count: 0 })"
              >
                <div class="nc-balancer-meta">
                  <DkBadge tone="info" size="sm">
                    {{
                      item.upstream.protocol === 'least-ping'
                        ? tSysXray('balancersProtocolLeastPing')
                        : tSysXray('balancersProtocolRoundRobin')
                    }}
                  </DkBadge>
                  <DkBadge :tone="item.upstream.enabled ? 'success' : 'neutral'" size="sm">
                    {{ item.upstream.enabled ? t('system.common.enabled') : t('system.common.disabled') }}
                  </DkBadge>
                  <DkBadge tone="neutral" size="sm">
                    {{ tSysXray('balancersMembersCount', { count: item.memberLabels.length }) }}
                  </DkBadge>
                  <DkButton
                    variant="text"
                    size="sm"
                    icon="external-link"
                    @click="router.push('/traffic/egress')"
                  >
                    {{ tSysXray('balancersManageAction') }}
                  </DkButton>
                </div>
              </DkTonalRow>
            </div>
          </DkSettingGroup>
        </template>

        <!-- TAB 4: ADVANCED JSON SLICE INSPECTOR -->
        <template v-else>
          <DkBanner
            v-if="xrayQuery.data.value?.redacted"
            tone="warning"
            :title="t('system.xray.redactedTitle')"
            :description="t('system.xray.redactedDesc')"
          >
            <template #actions>
              <DkButton variant="filled" size="sm" icon="shield-check" @click="onUnlockPlaintext">
                {{ t('system.xray.unlockPlaintextAction') }}
              </DkButton>
            </template>
          </DkBanner>

          <DkSettingGroup icon="code" :title="t('system.xray.renderedTitle')">
            <template #actions>
              <div class="nc-xray-jumps">
                <DkButton
                  v-if="contextualJump"
                  variant="tonal"
                  size="sm"
                  :icon="contextualJump.icon"
                  @click="router.push(contextualJump.to)"
                >
                  {{ tXray('editSection', { target: contextualJump.label }) }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="copy" :disabled="!formatted" @click="copyConfig">
                  {{ t('system.xray.copyAction') }}
                </DkButton>
                <DkButton variant="tonal" size="sm" icon="download" :disabled="!formatted" @click="downloadConfig">
                  {{ tXray('downloadAction') }}
                </DkButton>
              </div>
            </template>

            <div class="nc-xray-slice-bar">
              <DkTabs
                :model-value="activeSlice"
                :items="sliceTabs"
                :label="tXray('sliceTabsLabel')"
                @update:model-value="v => { activeSlice = v as XraySlice }"
              />
            </div>

            <DkCodeBlock :code="formatted" max-height="620px" />
          </DkSettingGroup>
        </template>
      </div>
    </DkAsyncBoundary>

    <DkStickyActionBar
      :visible="isDirty && activeTab !== 'json'"
      :summary="tXray('unsavedSummary')"
    >
      <template #actions>
        <DkButton variant="text" :disabled="saving" @click="resetDraft">
          {{ tXray('resetAction') }}
        </DkButton>
        <DkButton variant="filled" icon="check" :loading="saving" @click="saveXrayConfig">
          {{ tXray('saveAndApplyAction') }}
        </DkButton>
      </template>
    </DkStickyActionBar>
  </DkWorkPage>
</template>

<style scoped>
.nc-xray-workbench {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.nc-xray-jumps {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-xray-slice-bar {
  margin-bottom: 10px;
}

.nc-empty-box {
  padding: 16px;
  text-align: center;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-inset);
}

.nc-dns-list,
.nc-balancer-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.nc-dns-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  border-radius: var(--dk-radius-md);
  border: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface-container-low);
}

.nc-dns-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 10px;
}

.nc-dns-card__foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.nc-dns-switches,
.nc-balancer-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.nc-inline-switch {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--dk-text-sm);
}

.nc-host-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-host-row {
  display: grid;
  grid-template-columns: 1fr 1fr auto;
  align-items: end;
  gap: 8px;
}

.nc-advanced-disclosure {
  margin-top: 8px;
  border: 1px solid var(--md-sys-color-outline-variant);
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
  overflow: hidden;
}

.nc-advanced-disclosure__summary {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  cursor: pointer;
  user-select: none;
  font-size: var(--dk-text-sm);
  font-weight: 500;
  color: var(--md-sys-color-on-surface-variant);
}

.nc-advanced-disclosure__summary:hover {
  color: var(--md-sys-color-on-surface);
}

.nc-advanced-disclosure__body {
  padding: 0 14px 12px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface);
}
</style>
