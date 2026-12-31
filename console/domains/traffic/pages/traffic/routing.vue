<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useJobTracker, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkDialog,
  DkField,
  DkGrid,
  DkIconButton,
  DkKeyValue,
  DkSegmentedControl,
  DkSelect,
  DkSettingGroup,
  DkStatCard,
  DkSwitch,
  DkTabs,
  DkText,
  DkTonalRow,
  DkWorkPage,
  useToast,
  type DkSelectOption,
  type DkTabItem,
  type DkTableColumn,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  applyTrafficNodeConfig,
  fetchTrafficNodeConfig,
  matchRoute,
  previewTrafficNodeConfig,
  type CatalogueEdit,
  type ConfigResponse,
  type Network,
  type RoutingMatchResponse,
  type Rule,
} from '../../api/trafficApi.ts'
import RuleEditorDrawer from '../../components/RuleEditorDrawer.vue'
import {
  resolveOutboundName,
  useTrafficCatalogue,
} from '../../composables/useTrafficCatalogue.ts'

type RuleRow = {
  id: string
  rule: Rule
  index: number
}

const CUSTOM_INBOUND_SENTINEL = '__custom__'
const SUPPORTED_SNIFF_PROTOCOLS = new Set(['bittorrent', 'http', 'tls', 'quic'])

const { t } = useConsoleI18n()
const toast = useToast()
const router = useRouter()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()
const { overviewQuery, overview, committing, runDryRun, commitEdits } = useTrafficCatalogue()

type RoutingTab = 'basic' | 'rules' | 'tester'
const activeTab = ref<RoutingTab>('rules')

// Xray global routing domainStrategy & domainMatcher (loaded from /config)
const nodeConfigQuery = useScopedQuery({
  queryKey: ['nodectl', 'config'],
  queryFn: fetchTrafficNodeConfig,
})
type XrayRuntimeConfig = NonNullable<ConfigResponse['config']['xray']>
type XrayDomainStrategy = XrayRuntimeConfig['domain_strategy']
type XrayDomainMatcher = XrayRuntimeConfig['domain_matcher']

const domainStrategy = ref<XrayDomainStrategy>('IPIfNonMatch')
const domainMatcher = ref<XrayDomainMatcher>('hybrid')
const savingStrategy = ref(false)

watch(
  () => nodeConfigQuery.data.value?.config.xray,
  (xray) => {
    if (!xray) return
    domainStrategy.value = xray.domain_strategy ?? 'IPIfNonMatch'
    domainMatcher.value = xray.domain_matcher ?? 'hybrid'
  },
  { immediate: true },
)

const strategyDirty = computed(() => {
  const xray = nodeConfigQuery.data.value?.config.xray
  if (!xray) return false
  return domainStrategy.value !== xray.domain_strategy || domainMatcher.value !== xray.domain_matcher
})

const domainStrategyOptions = computed<DkSelectOption[]>(() => [
  { value: 'AsIs', label: 'AsIs' },
  { value: 'IPIfNonMatch', label: 'IPIfNonMatch' },
  { value: 'IPOnDemand', label: 'IPOnDemand' },
])

const domainMatcherOptions = computed<DkSelectOption[]>(() => [
  { value: 'hybrid', label: 'hybrid' },
  { value: 'linear', label: 'linear' },
])

async function saveRoutingStrategy() {
  const current = nodeConfigQuery.data.value?.config
  if (!current) return
  savingStrategy.value = true
  try {
    const nextConfig: ConfigResponse['config'] = JSON.parse(JSON.stringify(current)) as ConfigResponse['config']
    nextConfig.xray = {
      dns: nextConfig.xray?.dns ?? null,
      fakedns: nextConfig.xray?.fakedns ?? null,
      log: nextConfig.xray?.log ?? null,
      log_level: nextConfig.xray?.log_level ?? 'warning',
      observatory: nextConfig.xray?.observatory ?? null,
      policy: nextConfig.xray?.policy ?? null,
      stats_enabled: nextConfig.xray?.stats_enabled ?? true,
      domain_strategy: domainStrategy.value,
      domain_matcher: domainMatcher.value,
    }
    const preview = await previewTrafficNodeConfig({ config: nextConfig })
    const task = await applyTrafficNodeConfig({
      plan: preview.plan,
      confirm: preview.plan,
    })
    const status = await jobTracker.pollJob(task.job, 1000, 180)
    if (status.ok === false) {
      const failedStep = status.steps?.find(s => s.status === 'failed')?.detail
      toast.error(
        t('traffic.common.commitFailed'),
        failedStep || status.message || status.error || undefined,
      )
      return
    }
    toast.success(t('traffic.routing.strategySavedToast'))
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'catalogue'] }),
    ])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    savingStrategy.value = false
  }
}

const routingTabs = computed<DkTabItem[]>(() => [
  { id: 'basic', label: t('traffic.routing.tabBasic'), icon: 'sliders' },
  { id: 'rules', label: t('traffic.routing.tabRules'), icon: 'list-ordered', badge: String(orderedRules.value.length) },
  { id: 'tester', label: t('traffic.routing.tabTester'), icon: 'git-branch' },
])

const PRESET_BLOCK_PRIVATE_ID = 'preset-block-private'
const PRESET_BLOCK_BT_ID = 'preset-block-bittorrent'

const rulesMap = computed(() => overview.value?.catalogue.rules ?? {})
const upstreamsMap = computed(() => overview.value?.catalogue.upstreams ?? {})
const managedInbounds = computed(() => overview.value?.catalogue.inbounds ?? {})
const builtinOutbounds = computed(() => overview.value?.builtin_outbounds ?? [])

const cnWarpEnabled = computed(() =>
  builtinOutbounds.value.some(b => b.tag === 'cn-warp' && b.enabled),
)

const activeRuleCount = computed(() =>
  Object.values(rulesMap.value).filter(r => r.enabled).length,
)

const blockPrivateRule = computed(() => rulesMap.value[PRESET_BLOCK_PRIVATE_ID] ?? null)
const blockBtRule = computed(() => rulesMap.value[PRESET_BLOCK_BT_ID] ?? null)

function nextUniqueOrder(preferred: number, extraUsed?: Set<number>): number {
  const used = new Set(Object.values(rulesMap.value).map(r => r.order))
  if (extraUsed) {
    for (const o of extraUsed) used.add(o)
  }
  let candidate = preferred
  while (used.has(candidate) && candidate < 65535) {
    candidate += 1
  }
  return candidate
}

async function togglePresetBlockPrivate(nextEnabled: boolean) {
  const existing = blockPrivateRule.value
  if (existing) {
    await commitEdits([
      { kind: 'rule', id: PRESET_BLOCK_PRIVATE_ID, value: { ...existing, enabled: nextEnabled } },
    ])
    return
  }
  if (!nextEnabled) return
  await commitEdits([
    {
      kind: 'rule',
      id: PRESET_BLOCK_PRIVATE_ID,
      value: {
        name: t('traffic.routing.presetBlockPrivateRuleName'),
        order: nextUniqueOrder(10),
        enabled: true,
        inbounds: [],
        domains: [],
        ips: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', 'fc00::/7', 'fe80::/10'],
        protocols: [],
        port_min: null,
        port_max: null,
        network: null,
        outbound: 'block',
      },
    },
  ])
}

async function togglePresetBlockBt(nextEnabled: boolean) {
  const existing = blockBtRule.value
  if (existing) {
    await commitEdits([
      { kind: 'rule', id: PRESET_BLOCK_BT_ID, value: { ...existing, enabled: nextEnabled } },
    ])
    return
  }
  if (!nextEnabled) return
  await commitEdits([
    {
      kind: 'rule',
      id: PRESET_BLOCK_BT_ID,
      value: {
        name: t('traffic.routing.presetBlockBtRuleName'),
        order: nextUniqueOrder(20),
        enabled: true,
        inbounds: [],
        domains: [],
        ips: [],
        protocols: ['bittorrent'],
        port_min: null,
        port_max: null,
        network: null,
        outbound: 'block',
      },
    },
  ])
}

const orderedRules = computed<RuleRow[]>(() =>
  Object.entries(rulesMap.value)
    .toSorted(([, a], [, b]) => a.order - b.order)
    .map(([id, rule], index) => ({ id, rule, index })),
)

const nextRuleOrder = computed(() => {
  if (orderedRules.value.length === 0) return 10
  const maxOrder = orderedRules.value[orderedRules.value.length - 1]!.rule.order
  return Math.min(65535, maxOrder + 10)
})

function resolveInboundLabel(target: string): string {
  const managed = managedInbounds.value[target]
  if (managed) return managed.remark || target.slice(0, 8)
  return target
}

function summarizeMatchers(rule: Rule): string[] {
  const chips: string[] = []
  if (rule.inbounds.length > 0) {
    const names = rule.inbounds.map(resolveInboundLabel)
    chips.push(`${t('traffic.routing.chipInbound')}: ${names.slice(0, 2).join(', ')}${names.length > 2 ? ` +${names.length - 2}` : ''}`)
  }
  if (rule.domains.length > 0) {
    chips.push(`${t('traffic.routing.chipDomain')}: ${rule.domains.slice(0, 2).join(', ')}${rule.domains.length > 2 ? ` +${rule.domains.length - 2}` : ''}`)
  }
  if (rule.ips.length > 0) {
    chips.push(`IP: ${rule.ips.slice(0, 2).join(', ')}${rule.ips.length > 2 ? ` +${rule.ips.length - 2}` : ''}`)
  }
  if ((rule.source_ips?.length ?? 0) > 0) {
    chips.push(`${t('traffic.routing.chipSourceIp')}: ${rule.source_ips!.slice(0, 2).join(', ')}${rule.source_ips!.length > 2 ? ` +${rule.source_ips!.length - 2}` : ''}`)
  }
  if (rule.source_ports?.trim()) {
    chips.push(`${t('traffic.routing.chipSourcePort')}: ${rule.source_ports.trim()}`)
  }
  if ((rule.users?.length ?? 0) > 0) {
    chips.push(`${t('traffic.routing.chipUser')}: ${rule.users!.slice(0, 2).join(', ')}${rule.users!.length > 2 ? ` +${rule.users!.length - 2}` : ''}`)
  }
  if ((rule.protocols?.length ?? 0) > 0) {
    chips.push(`${t('traffic.routing.chipProtocol')}: ${rule.protocols!.join(', ')}`)
  }
  if (rule.port_min != null || rule.port_max != null) {
    const min = rule.port_min ?? 1
    const max = rule.port_max ?? 65535
    chips.push(`${t('traffic.routing.chipPort')}: ${min === max ? min : `${min}-${max}`}`)
  }
  if (rule.network) {
    chips.push(rule.network.toUpperCase())
  }
  if (chips.length === 0) {
    chips.push(t('traffic.routing.chipMatchAll'))
  }
  return chips
}

const columns = computed<DkTableColumn<RuleRow>[]>(() => [
  { key: 'order', label: t('traffic.routing.colOrder'), width: '108px' },
  { key: 'name', label: t('traffic.routing.colName'), minWidth: '150px' },
  { key: 'matchers', label: t('traffic.routing.colMatchers'), minWidth: '210px' },
  { key: 'outbound', label: t('traffic.routing.colOutbound'), width: '148px' },
  { key: 'enabled', label: t('traffic.routing.colEnabled'), width: '76px' },
  { key: 'actions', label: t('traffic.routing.colActions'), width: '116px', align: 'right', sticky: 'right' },
])

// Drawer state
const drawerOpen = ref(false)
const editingId = ref<string | null>(null)
const editingRule = computed(() => (editingId.value ? rulesMap.value[editingId.value] ?? null : null))

function openCreate() {
  editingId.value = null
  drawerOpen.value = true
}

function openEdit(row: RuleRow) {
  editingId.value = row.id
  drawerOpen.value = true
}

// Reorder adjacent rules atomically in one commit
async function moveRule(row: RuleRow, delta: -1 | 1) {
  const neighbor = orderedRules.value[row.index + delta]
  if (!neighbor) return
  const orderA = row.rule.order
  const orderB = neighbor.rule.order
  await commitEdits([
    {
      kind: 'rule',
      id: row.id,
      value: { ...row.rule, order: orderB },
    },
    {
      kind: 'rule',
      id: neighbor.id,
      value: { ...neighbor.rule, order: orderA },
    },
  ])
}

async function toggleEnabled(row: RuleRow, nextEnabled: boolean) {
  await commitEdits([
    {
      kind: 'rule',
      id: row.id,
      value: { ...row.rule, enabled: nextEnabled },
    },
  ])
}

// Delete confirmation
const deleteTarget = ref<RuleRow | null>(null)

async function confirmDelete() {
  if (!deleteTarget.value) return
  const id = deleteTarget.value.id
  const res = await commitEdits([
    {
      kind: 'rule',
      id,
      value: null,
    },
  ])
  if (res) {
    deleteTarget.value = null
  }
}

// Export / Import Rules JSON
function exportRulesJson() {
  const payload = orderedRules.value.map(r => r.rule)
  const json = JSON.stringify(payload, null, 2)
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'nodectl-routing-rules.json'
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
  toast.success(t('traffic.routing.exportSuccess', { count: payload.length }))
}

const importModalOpen = ref(false)
const importJsonText = ref('')
const importFileInput = ref<HTMLInputElement | null>(null)

function openImportModal() {
  importJsonText.value = ''
  importModalOpen.value = true
}

function toStringArray(val: unknown): string[] {
  if (Array.isArray(val)) {
    return val.map(v => String(v).trim()).filter(Boolean)
  }
  if (typeof val === 'string' && val.trim()) {
    return val.split(/[\n,]+/).map(s => s.trim()).filter(Boolean)
  }
  return []
}

function parseXrayPortRange(raw: unknown): { port_min: number | null; port_max: number | null } {
  if (typeof raw === 'number' && Number.isFinite(raw) && raw >= 1 && raw <= 65535) {
    return { port_min: raw, port_max: raw }
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!trimmed) return { port_min: null, port_max: null }
    const firstPart = trimmed.split(',')[0]?.trim() ?? ''
    if (firstPart.includes('-')) {
      const [a, b] = firstPart.split('-').map(s => Number.parseInt(s.trim(), 10))
      if (a && b && a >= 1 && b <= 65535 && a <= b) {
        return { port_min: a, port_max: b }
      }
    } else {
      const p = Number.parseInt(firstPart, 10)
      if (Number.isFinite(p) && p >= 1 && p <= 65535) {
        return { port_min: p, port_max: p }
      }
    }
  }
  return { port_min: null, port_max: null }
}

function parseImportedRules(rawText: string): { rules: Rule[]; error: string | null } {
  const trimmed = rawText.trim()
  if (!trimmed) return { rules: [], error: null }
  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return { rules: [], error: t('traffic.routing.importErrInvalidJson') }
  }

  let items: unknown[] | null = null
  if (Array.isArray(parsed)) {
    items = parsed
  } else if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>
    if (Array.isArray(obj.rules)) {
      items = obj.rules
    } else if (obj.routing && typeof obj.routing === 'object' && Array.isArray((obj.routing as Record<string, unknown>).rules)) {
      items = (obj.routing as Record<string, unknown>).rules as unknown[]
    }
  }

  if (!items || items.length === 0) {
    return { rules: [], error: t('traffic.routing.importErrEmpty') }
  }
  if (items.length > 32) {
    return { rules: [], error: t('traffic.routing.importErrTooMany') }
  }

  const assignedOrders = new Set<number>()
  let cursorOrder = nextRuleOrder.value
  const resultRules: Rule[] = []

  for (let i = 0; i < items.length; i += 1) {
    const item = items[i]
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return { rules: [], error: t('traffic.routing.importErrInvalidItem', { index: i + 1 }) }
    }
    const rec = item as Record<string, unknown>

    // Detect nodectl Rule shape vs raw Xray routing rule shape
    const isXrayShape =
      'outboundTag' in rec
      || 'balancerTag' in rec
      || 'inboundTag' in rec
      || 'domain' in rec
      || 'ip' in rec
      || 'source' in rec
      || 'sourcePort' in rec
      || 'user' in rec

    const preferredOrder =
      typeof rec.order === 'number' && Number.isFinite(rec.order) && rec.order >= 0 && rec.order <= 65535
        ? Math.trunc(rec.order)
        : cursorOrder
    const order = nextUniqueOrder(preferredOrder, assignedOrders)
    assignedOrders.add(order)
    cursorOrder = Math.min(65535, Math.max(cursorOrder, order) + 10)

    if (isXrayShape) {
      const ruleName =
        (typeof rec.ruleTag === 'string' && rec.ruleTag.trim())
        || (typeof rec.name === 'string' && rec.name.trim())
        || `Imported Rule ${i + 1}`
      const rawNet = typeof rec.network === 'string' ? rec.network.trim().toLowerCase() : ''
      const net: Network | null = rawNet === 'tcp' || rawNet === 'udp' ? rawNet : null
      const { port_min, port_max } = parseXrayPortRange(rec.port)
      const balancerTagVal = typeof rec.balancerTag === 'string' && rec.balancerTag.trim()
        ? rec.balancerTag.trim()
        : null
      const outboundVal = balancerTagVal
        ? ''
        : (typeof rec.outboundTag === 'string' && rec.outboundTag.trim() ? rec.outboundTag.trim() : 'direct')
      const sourcePortsVal =
        typeof rec.sourcePort === 'number'
          ? String(rec.sourcePort)
          : (typeof rec.sourcePort === 'string' && rec.sourcePort.trim() ? rec.sourcePort.trim() : null)

      resultRules.push({
        name: ruleName.slice(0, 64),
        order,
        enabled: typeof rec.enabled === 'boolean' ? rec.enabled : true,
        inbounds: toStringArray(rec.inboundTag),
        domains: toStringArray(rec.domain),
        ips: toStringArray(rec.ip),
        source_ips: toStringArray(rec.source),
        source_ports: sourcePortsVal,
        users: toStringArray(rec.user),
        protocols: toStringArray(rec.protocol).filter(p => SUPPORTED_SNIFF_PROTOCOLS.has(p.toLowerCase())).map(p => p.toLowerCase()),
        port_min,
        port_max,
        network: net,
        outbound: outboundVal,
        balancer_tag: balancerTagVal,
      })
    } else {
      const ruleName = (typeof rec.name === 'string' && rec.name.trim()) || `Imported Rule ${i + 1}`
      const rawNet = typeof rec.network === 'string' ? rec.network.trim().toLowerCase() : ''
      const net: Network | null = rawNet === 'tcp' || rawNet === 'udp' ? rawNet : null
      const balancerTagVal = typeof rec.balancer_tag === 'string' && rec.balancer_tag.trim()
        ? rec.balancer_tag.trim()
        : null
      const outboundVal = balancerTagVal
        ? ''
        : (typeof rec.outbound === 'string' && rec.outbound.trim() ? rec.outbound.trim() : 'direct')

      resultRules.push({
        name: ruleName.slice(0, 64),
        order,
        enabled: typeof rec.enabled === 'boolean' ? rec.enabled : true,
        inbounds: toStringArray(rec.inbounds),
        domains: toStringArray(rec.domains),
        ips: toStringArray(rec.ips),
        source_ips: toStringArray(rec.source_ips),
        source_ports: typeof rec.source_ports === 'string' && rec.source_ports.trim() ? rec.source_ports.trim() : null,
        users: toStringArray(rec.users),
        protocols: toStringArray(rec.protocols).filter(p => SUPPORTED_SNIFF_PROTOCOLS.has(p.toLowerCase())).map(p => p.toLowerCase()),
        port_min: typeof rec.port_min === 'number' ? rec.port_min : null,
        port_max: typeof rec.port_max === 'number' ? rec.port_max : null,
        network: net,
        outbound: outboundVal,
        balancer_tag: balancerTagVal,
      })
    }
  }

  return { rules: resultRules, error: null }
}

const importPreview = computed(() => parseImportedRules(importJsonText.value))

function onImportFileSelected(event: Event) {
  const input = event.target as HTMLInputElement | null
  const file = input?.files?.[0]
  if (!file) return
  const reader = new FileReader()
  reader.addEventListener('load', () => {
    importJsonText.value = typeof reader.result === 'string' ? reader.result : ''
  })
  reader.readAsText(file)
  if (input) input.value = ''
}

async function handleConfirmImport() {
  const { rules, error } = importPreview.value
  if (error || rules.length === 0) {
    toast.warning(error || t('traffic.routing.importErrEmpty'))
    return
  }
  const edits: CatalogueEdit[] = rules.map(rule => ({
    kind: 'rule',
    id: null,
    value: rule,
  }))
  const res = await commitEdits(edits)
  if (res) {
    importModalOpen.value = false
    importJsonText.value = ''
  }
}

// Route simulator state
const selectedInbound = ref('')
const customInbound = ref('')
const domain = ref('example.com')
const ip = ref('')
const port = ref('443')
const sourceIp = ref('')
const sourcePort = ref('')
const simUser = ref('')
const network = ref<Network>('tcp')
const simBusy = ref(false)
const result = ref<RoutingMatchResponse | null>(null)

const simulatorInboundOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = []
  for (const [id, ib] of Object.entries(managedInbounds.value)) {
    opts.push({
      value: ib.tag || id,
      label: `${ib.remark || id.slice(0, 8)} (${ib.protocol})`,
    })
  }
  opts.push({
    value: CUSTOM_INBOUND_SENTINEL,
    label: t('traffic.routing.customInboundOption'),
  })
  return opts
})

watch(
  simulatorInboundOptions,
  (opts) => {
    const valid = opts.some(o => o.value === selectedInbound.value)
    if (!selectedInbound.value || !valid) {
      selectedInbound.value = opts[0]?.value ?? CUSTOM_INBOUND_SENTINEL
    }
  },
  { immediate: true },
)

const networkOptions = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
]

const resolvedSimInbound = computed(() =>
  selectedInbound.value === CUSTOM_INBOUND_SENTINEL
    ? customInbound.value.trim()
    : selectedInbound.value,
)

const resolvedResultOutbound = computed(() =>
  result.value ? resolveOutboundName(result.value.outbound, upstreamsMap.value) : null,
)

async function simulate() {
  simBusy.value = true
  try {
    const parsedSourcePort = sourcePort.value.trim()
      ? Number.parseInt(sourcePort.value.trim(), 10)
      : null
    result.value = await matchRoute({
      inbound: resolvedSimInbound.value || simulatorInboundOptions.value[0]?.value || '',
      domain: domain.value.trim(),
      ip: ip.value.trim(),
      port: Number.parseInt(port.value, 10) || 443,
      network: network.value,
      source_ip: sourceIp.value.trim() || undefined,
      source_port: parsedSourcePort !== null && Number.isFinite(parsedSourcePort) ? parsedSourcePort : null,
      user: simUser.value.trim() || undefined,
    })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    simBusy.value = false
  }
}

async function simulateFromRule(row: RuleRow) {
  const r = row.rule
  if (r.inbounds.length > 0) {
    const first = r.inbounds[0]!
    const hasOption = simulatorInboundOptions.value.some(o => o.value === first)
    if (hasOption) {
      selectedInbound.value = first
    } else {
      selectedInbound.value = CUSTOM_INBOUND_SENTINEL
      customInbound.value = first
    }
  }
  if (r.domains.length > 0) {
    domain.value = r.domains[0]!.replace(/^(geosite|domain|full):/, '')
  }
  if (r.ips.length > 0) {
    ip.value = r.ips[0]!.split('/')[0] ?? ''
  } else {
    ip.value = ''
  }
  if ((r.source_ips?.length ?? 0) > 0) {
    sourceIp.value = r.source_ips![0]!.split('/')[0] ?? ''
  } else {
    sourceIp.value = ''
  }
  if (r.source_ports?.trim()) {
    const firstPort = r.source_ports.trim().split(',')[0]?.split('-')[0]?.trim() ?? ''
    sourcePort.value = firstPort
  } else {
    sourcePort.value = ''
  }
  if ((r.users?.length ?? 0) > 0) {
    simUser.value = r.users![0] ?? ''
  } else {
    simUser.value = ''
  }
  port.value = String(r.port_min ?? 443)
  network.value = r.network ?? 'tcp'
  activeTab.value = 'tester'
  await simulate()
}
</script>

<template>
  <DkWorkPage wide :title="t('traffic.routing.title')" :description="t('traffic.routing.description')">
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('traffic.routing.addRule') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="refresh-cw"
        :loading="overviewQuery.isFetching.value"
        @click="overviewQuery.refetch()"
      >
        {{ t('traffic.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="overviewQuery.isPending.value || overviewQuery.isFetching.value"
      :has-data="Boolean(overviewQuery.data.value)"
      :resolved="overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value"
      skeleton-variant="queue"
      show-progress
      @retry="overviewQuery.refetch()"
    >
      <DkTabs
        :model-value="activeTab"
        :items="routingTabs"
        :label="t('traffic.routing.title')"
        @update:model-value="v => { activeTab = v as RoutingTab }"
      />

      <!-- TAB 1: BASIC ROUTING -->
      <template v-if="activeTab === 'basic'">
        <div class="nc-routing-kpis">
          <DkStatCard
            :label="t('traffic.routing.statActiveRules')"
            :value="`${activeRuleCount} / ${orderedRules.length}`"
            tone="primary"
          />
          <DkStatCard
            :label="t('traffic.routing.statDefaultOutbound')"
            value="direct"
            tone="success"
          />
          <DkStatCard
            :label="t('traffic.routing.statCnWarp')"
            :value="cnWarpEnabled ? t('traffic.common.enabled') : t('traffic.common.disabled')"
            :tone="cnWarpEnabled ? 'primary' : 'default'"
          />
          <DkStatCard
            :label="t('traffic.routing.statCustomOutbounds')"
            :value="String(Object.keys(upstreamsMap).length)"
          />
        </div>

        <DkSettingGroup
          icon="sliders"
          :title="t('traffic.routing.strategySectionTitle')"
          :description="t('traffic.routing.strategySectionDesc')"
        >
          <template v-if="strategyDirty" #actions>
            <DkButton
              variant="filled"
              size="sm"
              icon="check"
              :loading="savingStrategy"
              @click="saveRoutingStrategy"
            >
              {{ t('traffic.common.saveAndApply') }}
            </DkButton>
          </template>
          <DkGrid :cols="2" gap="md">
            <DkSelect
              :model-value="domainStrategy"
              :label="t('traffic.routing.domainStrategyLabel')"
              :options="domainStrategyOptions"
              :disabled="savingStrategy || !nodeConfigQuery.data.value"
              @update:model-value="v => { domainStrategy = v as XrayDomainStrategy }"
            />
            <DkSelect
              :model-value="domainMatcher"
              :label="t('traffic.routing.domainMatcherLabel')"
              :options="domainMatcherOptions"
              :disabled="savingStrategy || !nodeConfigQuery.data.value"
              @update:model-value="v => { domainMatcher = v as XrayDomainMatcher }"
            />
          </DkGrid>
        </DkSettingGroup>

        <DkSettingGroup
          icon="shield"
          :title="t('traffic.routing.quickPresetsTitle')"
          :description="t('traffic.routing.quickPresetsDesc')"
        >
          <div class="nc-preset-list">
            <DkTonalRow
              :label="t('traffic.routing.presetBlockPrivateTitle')"
              :description="t('traffic.routing.presetBlockPrivateDesc')"
            >
              <DkSwitch
                :model-value="Boolean(blockPrivateRule?.enabled)"
                :disabled="committing"
                :aria-label="t('traffic.routing.presetBlockPrivateTitle')"
                @update:model-value="v => togglePresetBlockPrivate(Boolean(v))"
              />
            </DkTonalRow>
            <DkTonalRow
              :label="t('traffic.routing.presetBlockBtTitle')"
              :description="t('traffic.routing.presetBlockBtDesc')"
            >
              <DkSwitch
                :model-value="Boolean(blockBtRule?.enabled)"
                :disabled="committing"
                :aria-label="t('traffic.routing.presetBlockBtTitle')"
                @update:model-value="v => togglePresetBlockBt(Boolean(v))"
              />
            </DkTonalRow>
            <DkTonalRow
              :label="t('traffic.routing.presetCnWarpTitle')"
              :description="t('traffic.routing.fallbackCnWarpDesc')"
            >
              <div class="nc-inline-actions">
                <DkBadge :tone="cnWarpEnabled ? 'info' : 'neutral'" size="sm">
                  {{ cnWarpEnabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
                </DkBadge>
                <DkButton variant="text" size="sm" icon="external-link" @click="router.push('/traffic/egress')">
                  {{ t('traffic.routing.manageOutboundsAction') }}
                </DkButton>
              </div>
            </DkTonalRow>
            <DkTonalRow
              :label="t('traffic.routing.presetDefaultOutboundTitle')"
              :description="t('traffic.routing.fallbackDirectDesc')"
            >
              <DkBadge tone="success" size="sm">direct-default</DkBadge>
            </DkTonalRow>
          </div>
        </DkSettingGroup>
      </template>

      <!-- TAB 2: ORDERED ROUTING RULES TABLE -->
      <DkSettingGroup
        v-else-if="activeTab === 'rules'"
        icon="list-ordered"
        :title="t('traffic.routing.rulesTitle')"
        :description="t('traffic.routing.rulesDesc')"
      >
        <template #actions>
          <div class="nc-inline-actions">
            <DkButton
              variant="tonal"
              size="sm"
              icon="upload"
              @click="openImportModal"
            >
              {{ t('traffic.routing.importJsonAction') }}
            </DkButton>
            <DkButton
              variant="tonal"
              size="sm"
              icon="download"
              :disabled="orderedRules.length === 0"
              @click="exportRulesJson"
            >
              {{ t('traffic.routing.exportJsonAction') }}
            </DkButton>
          </div>
        </template>

        <DkDataTable
          :rows="orderedRules"
          :columns="columns"
          row-key="id"
          :loading="overviewQuery.isFetching.value"
          :empty-title="t('traffic.routing.emptyTitle')"
          :empty-description="t('traffic.routing.emptyDesc')"
        >
          <template #cell-order="{ row }">
            <div class="nc-order-cell">
              <DkText as="code" variant="mono">#{{ row.rule.order }}</DkText>
              <div class="nc-order-btns">
                <DkIconButton
                  icon="chevron-up"
                  size="sm"
                  :disabled="committing || row.index === 0"
                  :label="t('traffic.routing.moveUp')"
                  @click="moveRule(row, -1)"
                />
                <DkIconButton
                  icon="chevron-down"
                  size="sm"
                  :disabled="committing || row.index === orderedRules.length - 1"
                  :label="t('traffic.routing.moveDown')"
                  @click="moveRule(row, 1)"
                />
              </div>
            </div>
          </template>

          <template #cell-name="{ row }">
            <div class="nc-rule-name" :class="{ 'nc-rule-name--matched': result?.matched_rule === row.id }">
              <strong>{{ row.rule.name }}</strong>
              <DkBadge v-if="result?.matched_rule === row.id" tone="success" size="sm">
                {{ t('traffic.routing.matchedBadge') }}
              </DkBadge>
            </div>
          </template>

          <template #cell-matchers="{ row }">
            <div class="nc-matcher-chips">
              <DkBadge
                v-for="chip in summarizeMatchers(row.rule)"
                :key="chip"
                tone="neutral"
                size="sm"
              >
                {{ chip }}
              </DkBadge>
            </div>
          </template>

          <template #cell-outbound="{ row }">
            <div class="nc-inline-actions">
              <DkBadge
                :tone="resolveOutboundName(row.rule.balancer_tag || row.rule.outbound, upstreamsMap).tone"
                size="sm"
              >
                {{ resolveOutboundName(row.rule.balancer_tag || row.rule.outbound, upstreamsMap).label }}
              </DkBadge>
              <DkBadge v-if="row.rule.balancer_tag" tone="info" size="sm">
                {{ t('traffic.routing.balancerBadge') }}
              </DkBadge>
            </div>
          </template>

          <template #cell-enabled="{ row }">
            <DkSwitch
              :model-value="row.rule.enabled"
              :disabled="committing"
              :aria-label="row.rule.name"
              @update:model-value="v => toggleEnabled(row, Boolean(v))"
            />
          </template>

          <template #cell-actions="{ row }">
            <div class="nc-row-actions">
              <DkIconButton
                icon="play"
                size="sm"
                :label="t('traffic.routing.simulateThisRule')"
                @click="simulateFromRule(row)"
              />
              <DkIconButton
                icon="pencil"
                size="sm"
                :label="t('traffic.common.edit')"
                @click="openEdit(row)"
              />
              <DkIconButton
                icon="trash-2"
                size="sm"
                :label="t('traffic.common.delete')"
                @click="deleteTarget = row"
              />
            </div>
          </template>
        </DkDataTable>

        <!-- READ-ONLY SYSTEM FALLBACK FOOTER ROWS -->
        <div class="nc-fallback-strip">
          <DkText variant="caption" tone="muted">{{ t('traffic.routing.systemFallbacksTitle') }}</DkText>
          <div
            v-if="cnWarpEnabled"
            class="nc-fallback-row"
            :class="{ 'nc-fallback-row--matched': result && !result.matched_rule && result.rule_name === 'cn-warp-geosite' }"
          >
            <div class="nc-fallback-row__left">
              <DkBadge tone="neutral" size="sm">{{ t('traffic.routing.fallbackBadge') }}</DkBadge>
              <strong>cn-warp-geosite</strong>
              <DkText as="span" variant="caption" tone="muted">{{ t('traffic.routing.fallbackCnWarpDesc') }}</DkText>
            </div>
            <div class="nc-fallback-row__right">
              <DkBadge v-if="result && !result.matched_rule && result.rule_name === 'cn-warp-geosite'" tone="success" size="sm">
                {{ t('traffic.routing.matchedBadge') }}
              </DkBadge>
              <DkBadge tone="info" size="sm">cn-warp</DkBadge>
            </div>
          </div>

          <div
            class="nc-fallback-row"
            :class="{ 'nc-fallback-row--matched': result && !result.matched_rule && result.rule_name === 'direct-default' }"
          >
            <div class="nc-fallback-row__left">
              <DkBadge tone="neutral" size="sm">{{ t('traffic.routing.fallbackBadge') }}</DkBadge>
              <strong>direct-default</strong>
              <DkText as="span" variant="caption" tone="muted">{{ t('traffic.routing.fallbackDirectDesc') }}</DkText>
            </div>
            <div class="nc-fallback-row__right">
              <DkBadge v-if="result && !result.matched_rule && result.rule_name === 'direct-default'" tone="success" size="sm">
                {{ t('traffic.routing.matchedBadge') }}
              </DkBadge>
              <DkBadge tone="success" size="sm">direct</DkBadge>
            </div>
          </div>
        </div>
      </DkSettingGroup>

      <!-- TAB 3: ROUTE DECISION SIMULATOR -->
      <DkSettingGroup
        v-else
        icon="git-branch"
        :title="t('traffic.routing.inputTitle')"
        :description="t('traffic.routing.inputDesc')"
      >
        <template v-if="result && resolvedResultOutbound" #badge>
          <DkBadge :tone="resolvedResultOutbound.tone" size="sm">
            {{ resolvedResultOutbound.label }}
          </DkBadge>
        </template>
        <DkGrid :cols="2" gap="md">
          <DkSelect
            v-model="selectedInbound"
            :label="t('traffic.routing.inbound')"
            :options="simulatorInboundOptions"
          />
          <DkField
            v-if="selectedInbound === CUSTOM_INBOUND_SENTINEL"
            v-model="customInbound"
            :label="t('traffic.routing.customInboundLabel')"
            placeholder="xhttp"
          />
          <DkField v-model="domain" :label="t('traffic.routing.domain')" />
          <DkField v-model="ip" :label="t('traffic.routing.ip')" />
          <DkField v-model="port" type="number" :label="t('traffic.routing.port')" />
          <DkField
            v-model="sourceIp"
            :label="t('traffic.routing.sourceIp')"
            placeholder="10.0.0.1"
          />
          <DkField
            v-model="sourcePort"
            type="number"
            :label="t('traffic.routing.sourcePort')"
            placeholder="15000"
          />
          <DkField
            v-model="simUser"
            :label="t('traffic.routing.user')"
            placeholder="alice@example.com"
          />
        </DkGrid>
        <div class="nc-route-actions">
          <DkSegmentedControl
            :model-value="network"
            name="route-sim-network"
            :options="networkOptions"
            @update:model-value="v => { network = v as Network }"
          />
          <DkButton variant="filled" icon="play" :loading="simBusy" @click="simulate">
            {{ t('traffic.routing.simulate') }}
          </DkButton>
        </div>

        <div v-if="result && resolvedResultOutbound" class="nc-sim-result">
          <DkKeyValue
            :columns="result.matched_rule ? 3 : 2"
            :items="[
              { key: 'outbound', label: t('traffic.routing.outbound'), value: `${resolvedResultOutbound.label}${resolvedResultOutbound.label !== result.outbound ? ` (${result.outbound})` : ''}`, mono: true },
              { key: 'rule', label: t('traffic.routing.rule'), value: result.rule_name || t('traffic.routing.defaultRule') },
              ...(result.matched_rule ? [{ key: 'rule_id', label: t('traffic.routing.ruleId'), value: result.matched_rule, mono: true }] : []),
            ]"
          />
        </div>
      </DkSettingGroup>
    </DkAsyncBoundary>

    <RuleEditorDrawer
      v-model:open="drawerOpen"
      :editing-id="editingId"
      :initial-value="editingRule"
      :next-order="nextRuleOrder"
      :managed-inbounds="managedInbounds"
      :builtin-outbounds="builtinOutbounds"
      :upstreams="upstreamsMap"
      :busy="committing"
      :on-dry-run="runDryRun"
      :on-commit="commitEdits"
    />

    <DkDialog
      :open="importModalOpen"
      :title="t('traffic.routing.importModalTitle')"
      :description="t('traffic.routing.importModalDesc')"
      size="lg"
      @update:open="v => { importModalOpen = v }"
    >
      <div class="nc-import-dialog">
        <div class="nc-import-dialog__file">
          <input
            ref="importFileInput"
            type="file"
            accept=".json,application/json"
            class="nc-sr-file-input"
            @change="onImportFileSelected"
          >
          <DkButton
            variant="tonal"
            size="sm"
            icon="file-up"
            @click="importFileInput?.click()"
          >
            {{ t('traffic.routing.importChooseFile') }}
          </DkButton>
          <DkText variant="caption" tone="muted">
            {{ t('traffic.routing.importFormatHint') }}
          </DkText>
        </div>

        <DkField
          v-model="importJsonText"
          type="textarea"
          :rows="10"
          :label="t('traffic.routing.importJsonLabel')"
          :placeholder="t('traffic.routing.importJsonPlaceholder')"
        />

        <DkBanner
          v-if="importPreview.error"
          tone="danger"
          :title="importPreview.error"
        />
        <DkBanner
          v-else-if="importPreview.rules.length > 0"
          tone="success"
          :title="t('traffic.routing.importReadyTitle', { count: importPreview.rules.length })"
          :description="t('traffic.routing.importReadyDesc')"
        />
      </div>

      <template #footer>
        <DkButton variant="text" :disabled="committing" @click="importModalOpen = false">
          {{ t('traffic.common.cancel') }}
        </DkButton>
        <DkButton
          variant="filled"
          icon="check"
          :loading="committing"
          :disabled="Boolean(importPreview.error) || importPreview.rules.length === 0"
          @click="handleConfirmImport"
        >
          {{ t('traffic.routing.importApplyAction') }}
        </DkButton>
      </template>
    </DkDialog>

    <DkConfirmDangerDialog
      :open="Boolean(deleteTarget)"
      :title="t('traffic.routing.deleteTitle')"
      :description="t('traffic.routing.deleteDesc', { name: deleteTarget?.rule.name ?? '' })"
      :require-reason="false"
      :confirm-label="t('traffic.common.delete')"
      :cancel-label="t('traffic.common.cancel')"
      :loading="committing"
      @update:open="v => { if (!v) deleteTarget = null }"
      @confirm="confirmDelete"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-routing-kpis {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  min-inline-size: 0;
}

@media (max-width: 1023px) {
  .nc-routing-kpis {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 639px) {
  .nc-routing-kpis {
    grid-template-columns: minmax(0, 1fr);
  }
}

.nc-order-cell {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.nc-preset-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-inline-actions {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.nc-order-btns {
  display: inline-flex;
  align-items: center;
  gap: 2px;
}

.nc-rule-name {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-rule-name--matched {
  color: var(--dk-color-success);
}

.nc-matcher-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.nc-row-actions {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 4px;
}

.nc-fallback-strip {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px dashed var(--md-sys-color-outline-variant);
}

.nc-fallback-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
  padding: 8px 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  border: 1px solid transparent;
}

.nc-fallback-row--matched {
  border-color: var(--dk-color-success);
  background: var(--dk-color-success-container);
}

.nc-fallback-row__left {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.nc-fallback-row__right {
  display: flex;
  align-items: center;
  gap: 6px;
}

.nc-route-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 12px;
}

.nc-sim-result {
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}

.nc-import-dialog {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.nc-import-dialog__file {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.nc-sr-file-input {
  display: none;
}
</style>
