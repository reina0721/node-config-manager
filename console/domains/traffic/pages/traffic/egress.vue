<script setup lang="ts">
import { reportApiErrorToast, useFleetContext, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkDataTable,
  DkElevatedCard,
  DkGrid,
  DkIconButton,
  DkKeyValue,
  DkSettingGroup,
  DkSwitch,
  DkText,
  DkTrafficPill,
  DkWorkPage,
  useToast,
  type DkTableColumn,
} from '~/ui'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  fetchNetwork,
  fetchTrafficStats,
  probeEgress,
  type EgressProbeResponse,
  type EgressProtocol,
  type TrafficCounterDto,
  type Upstream,
} from '../../api/trafficApi.ts'
import UpstreamEditorDrawer from '../../components/UpstreamEditorDrawer.vue'
import WarpConfigDrawer, { type WarpDrawerMode } from '../../components/WarpConfigDrawer.vue'
import {
  isPoolProtocol,
  upstreamBalancerTag,
  upstreamOutboundTag,
  useTrafficCatalogue,
} from '../../composables/useTrafficCatalogue.ts'

type UpstreamRow = {
  id: string
  upstream: Upstream
  hasCredential: boolean
  viaChain: string[]
  refCount: number
}

const { t } = useConsoleI18n()
const toast = useToast()
const { currentPeer } = useFleetContext()

let disposed = false
onBeforeUnmount(() => {
  disposed = true
})

const networkQuery = useScopedQuery({
  queryKey: ['nodectl', 'network'],
  queryFn: fetchNetwork,
})

const statsQuery = useScopedQuery({
  queryKey: ['nodectl', 'traffic-stats'],
  queryFn: fetchTrafficStats,
  refetchInterval: 15_000,
})

const { overviewQuery, overview, committing, runDryRun, commitEdits } = useTrafficCatalogue()

const outboundStats = computed<Record<string, TrafficCounterDto>>(
  () => statsQuery.data.value?.outbounds ?? {},
)

function lookupOutboundTraffic(tags: readonly string[]): { upBytes: number; downBytes: number } {
  for (const tag of tags) {
    const counter = outboundStats.value[tag]
    if (counter) {
      return { upBytes: counter.up_bytes, downBytes: counter.down_bytes }
    }
  }
  return { upBytes: 0, downBytes: 0 }
}

const networkPayload = computed(() => networkQuery.data.value?.data)
const upstreamsMap = computed<Record<string, Upstream>>(
  () => overview.value?.catalogue.upstreams ?? {},
)
const rulesMap = computed(() => overview.value?.catalogue.rules ?? {})
const configuredCredSet = computed(
  () => new Set(overview.value?.configured_upstream_credentials ?? []),
)

const builtinOutbounds = computed(() => {
  const fromOverview = overview.value?.builtin_outbounds
  if (fromOverview && fromOverview.length > 0) return fromOverview
  return [
    { tag: 'direct', kind: 'direct', enabled: true, detail: t('traffic.egress.builtinDirectDesc') },
    { tag: 'block', kind: 'blackhole', enabled: true, detail: t('traffic.egress.builtinBlockDesc') },
    {
      tag: 'warp',
      kind: 'warp',
      enabled: Boolean(networkPayload.value?.warp_enabled),
      detail: t('traffic.egress.warpDesc'),
    },
    {
      tag: 'cn-warp',
      kind: 'cn-warp',
      enabled: Boolean(networkPayload.value?.cn_warp_enabled),
      detail: t('traffic.egress.cnWarpDesc'),
    },
  ]
})

function resolveViaChain(startId: string): string[] {
  const map = upstreamsMap.value
  const chain: string[] = []
  const seen = new Set<string>([startId])
  let cur = map[startId]?.via ?? null
  while (cur && !seen.has(cur) && chain.length < 8) {
    seen.add(cur)
    const hop = map[cur]
    if (!hop) break
    chain.push(hop.name)
    cur = hop.via ?? null
  }
  return chain
}

function countUpstreamReferences(targetId: string): number {
  let count = 0
  for (const [id, up] of Object.entries(upstreamsMap.value)) {
    if (id === targetId) continue
    if (up.via === targetId) count += 1
    if (up.members?.includes(targetId)) count += 1
  }
  const expectedTag = upstreamOutboundTag(targetId)
  const expectedBalancerTag = upstreamBalancerTag(targetId)
  for (const rule of Object.values(rulesMap.value)) {
    if (
      rule.outbound === expectedTag
      || rule.outbound === `upstream-${targetId}`
      || rule.outbound === targetId
      || rule.balancer_tag === expectedBalancerTag
      || rule.balancer_tag === `balancer-${targetId}`
    ) {
      count += 1
    }
  }
  return count
}

const upstreamRows = computed<UpstreamRow[]>(() =>
  Object.entries(upstreamsMap.value)
    .map(([id, upstream]) => ({
      id,
      upstream,
      hasCredential: configuredCredSet.value.has(id),
      viaChain: resolveViaChain(id),
      refCount: countUpstreamReferences(id),
    }))
    .toSorted((a, b) => a.upstream.name.localeCompare(b.upstream.name)),
)

const PROTOCOL_LABELS: Record<EgressProtocol, string> = {
  socks5: 'SOCKS5',
  'socks5-tls': 'SOCKS5-TLS',
  'https-connect': 'HTTPS',
  vless: 'VLESS',
  vmess: 'VMess',
  trojan: 'Trojan',
  shadowsocks: 'SS',
  'shadowsocks-2022': 'SS-2022',
  hysteria2: 'Hysteria2',
  wireguard: 'WireGuard',
  'round-robin': 'Round-Robin',
  'least-ping': 'Least-Ping',
}

function protocolTone(protocol: EgressProtocol): 'primary' | 'info' | 'neutral' {
  if (isPoolProtocol(protocol)) return 'info'
  if (protocol === 'vless' || protocol === 'hysteria2' || protocol === 'shadowsocks-2022' || protocol === 'wireguard') {
    return 'primary'
  }
  return 'neutral'
}

const columns = computed<DkTableColumn<UpstreamRow>[]>(() => [
  { key: 'name', label: t('traffic.egress.colName'), minWidth: '136px' },
  { key: 'protocol', label: t('traffic.egress.colProtocol'), width: '108px' },
  { key: 'endpoint', label: t('traffic.egress.colEndpoint'), minWidth: '164px' },
  { key: 'via', label: t('traffic.egress.colVia'), width: '96px' },
  { key: 'traffic', label: t('traffic.egress.colTraffic'), width: '132px' },
  { key: 'probe', label: t('traffic.egress.colProbe'), width: '136px' },
  { key: 'enabled', label: t('traffic.egress.colEnabled'), width: '72px' },
  { key: 'actions', label: t('traffic.egress.colActions'), width: '88px', align: 'right' },
])

// Editor drawer state
const drawerOpen = ref(false)
const editingId = ref<string | null>(null)
const editingUpstream = computed(() => (editingId.value ? upstreamsMap.value[editingId.value] ?? null : null))
const editingHasCredential = computed(() => (editingId.value ? configuredCredSet.value.has(editingId.value) : false))

function openCreate() {
  editingId.value = null
  drawerOpen.value = true
}

function openEdit(row: UpstreamRow) {
  editingId.value = row.id
  drawerOpen.value = true
}

// Inline enable/disable switch
async function toggleEnabled(row: UpstreamRow, nextEnabled: boolean) {
  await commitEdits([
    {
      kind: 'upstream',
      id: row.id,
      value: {
        ...row.upstream,
        enabled: nextEnabled,
      },
      credential: null,
      clear_credential: null,
    },
  ])
}

// Delete confirmation
const deleteTarget = ref<UpstreamRow | null>(null)

function requestDelete(row: UpstreamRow) {
  if (row.refCount > 0) {
    toast.warning(t('traffic.egress.deleteBlockedRef', { count: row.refCount }))
    return
  }
  deleteTarget.value = row
}

async function confirmDelete() {
  if (!deleteTarget.value) return
  const id = deleteTarget.value.id
  const res = await commitEdits([
    {
      kind: 'upstream',
      id,
      value: null,
      credential: null,
      clear_credential: null,
    },
  ])
  if (res) {
    deleteTarget.value = null
  }
}

// Live latency probe state (POST /catalogue/egress/probe)
const probingKeys = ref<Record<string, boolean>>({})
const probeResults = ref<Record<string, EgressProbeResponse>>({})
const probingAll = ref(false)
let probeEpoch = 0

watch([currentPeer, overview], () => {
  probeEpoch += 1
  probeResults.value = {}
  probingKeys.value = {}
})

function latencyTone(result: EgressProbeResponse): 'success' | 'warning' | 'danger' {
  if (!result.reachable || result.tcp_latency_ms === null || result.tcp_latency_ms === undefined) {
    return 'danger'
  }
  if (result.tcp_latency_ms < 150) return 'success'
  if (result.tcp_latency_ms <= 400) return 'warning'
  return 'danger'
}

function latencyLabel(result: EgressProbeResponse): string {
  if (result.reachable && result.tcp_latency_ms !== null && result.tcp_latency_ms !== undefined) {
    return `${result.tcp_latency_ms} ms`
  }
  if (result.error_code) {
    return `${t('traffic.egress.probeUnreachable')} (${result.error_code})`
  }
  return t('traffic.egress.probeUnreachable')
}

function isBuiltinProbeable(tag: string): boolean {
  return tag === 'direct' || tag === 'warp' || tag === 'cn-warp'
}

async function runBuiltinProbe(tag: string) {
  if (disposed || !isBuiltinProbeable(tag)) return
  const epoch = probeEpoch
  const key = `builtin:${tag}`
  probingKeys.value = { ...probingKeys.value, [key]: true }
  try {
    const res = await probeEgress({
      target: { kind: 'builtin', tag },
    })
    if (disposed || epoch !== probeEpoch) return
    probeResults.value = { ...probeResults.value, [key]: res }
  } catch (err) {
    if (!disposed && epoch === probeEpoch) {
      reportApiErrorToast(err)
    }
  } finally {
    if (!disposed && epoch === probeEpoch) {
      probingKeys.value = { ...probingKeys.value, [key]: false }
    }
  }
}

async function runProbe(row: UpstreamRow) {
  if (disposed || isPoolProtocol(row.upstream.protocol)) return
  const epoch = probeEpoch
  probingKeys.value = { ...probingKeys.value, [row.id]: true }
  try {
    const res = await probeEgress({
      target: { kind: 'upstream', id: row.id },
    })
    if (disposed || epoch !== probeEpoch) return
    probeResults.value = { ...probeResults.value, [row.id]: res }
  } catch (err) {
    if (!disposed && epoch === probeEpoch) {
      reportApiErrorToast(err)
    }
  } finally {
    if (!disposed && epoch === probeEpoch) {
      probingKeys.value = { ...probingKeys.value, [row.id]: false }
    }
  }
}

async function runProbeAll() {
  if (disposed || probingAll.value) return
  const tasks: Array<() => Promise<void>> = []
  for (const item of builtinOutbounds.value) {
    if (item.enabled && isBuiltinProbeable(item.tag)) {
      tasks.push(() => runBuiltinProbe(item.tag))
    }
  }
  for (const row of upstreamRows.value) {
    if (row.upstream.enabled && !isPoolProtocol(row.upstream.protocol)) {
      tasks.push(() => runProbe(row))
    }
  }
  if (tasks.length === 0) return

  const epoch = probeEpoch
  probingAll.value = true
  try {
    const concurrency = Math.min(4, tasks.length)
    let cursor = 0
    const workers = Array.from({ length: concurrency }, async () => {
      while (!disposed && epoch === probeEpoch && cursor < tasks.length) {
        const idx = cursor
        cursor += 1
        await tasks[idx]!()
      }
    })
    await Promise.allSettled(workers)
  } finally {
    if (!disposed) {
      probingAll.value = false
    }
  }
}

function refreshAll() {
  void networkQuery.refetch()
  void overviewQuery.refetch()
  void statsQuery.refetch()
}

function builtinLabel(tag: string): string {
  if (tag === 'direct') return t('traffic.egress.builtinDirectLabel')
  if (tag === 'block') return t('traffic.egress.builtinBlockLabel')
  if (tag === 'warp') return t('traffic.egress.warpCardTitle')
  if (tag === 'cn-warp') return t('traffic.egress.cnWarpCardTitle')
  return tag
}

function builtinDesc(tag: string, fallback: string): string {
  if (tag === 'direct') return t('traffic.egress.builtinDirectDesc')
  if (tag === 'block') return t('traffic.egress.builtinBlockDesc')
  if (tag === 'warp') return t('traffic.egress.warpDesc')
  if (tag === 'cn-warp') return t('traffic.egress.cnWarpDesc')
  return fallback
}

// Inline WARP / CN-WARP drawer state
const warpDrawerOpen = ref(false)
const warpDrawerMode = ref<WarpDrawerMode>('warp')

function isWarpConfigurable(tag: string): tag is WarpDrawerMode {
  return tag === 'warp' || tag === 'cn-warp'
}

function openWarpDrawer(mode: WarpDrawerMode) {
  warpDrawerMode.value = mode
  warpDrawerOpen.value = true
}
</script>

<template>
  <DkWorkPage wide :title="t('traffic.egress.title')" :description="t('traffic.egress.description')">
    <template #actions>
      <DkButton
        variant="tonal"
        icon="activity"
        :loading="probingAll"
        @click="runProbeAll"
      >
        {{ t('traffic.egress.testAllAction') }}
      </DkButton>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('traffic.egress.addOutbound') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="refresh-cw"
        :loading="networkQuery.isFetching.value || overviewQuery.isFetching.value"
        @click="refreshAll"
      >
        {{ t('traffic.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="(networkQuery.isPending.value && overviewQuery.isPending.value) || (networkQuery.isFetching.value && overviewQuery.isFetching.value)"
      :has-data="Boolean(networkQuery.data.value || overviewQuery.data.value)"
      :resolved="networkQuery.isSuccess.value || overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value ?? networkQuery.error.value"
      skeleton-variant="queue"
      show-progress
      @retry="refreshAll"
    >
      <!-- 1. BUILT-IN SYSTEM OUTBOUNDS & ISOLATED WARP -->
      <DkSettingGroup
        icon="shield"
        :title="t('traffic.egress.tunnelTitle')"
        :description="t('traffic.egress.tunnelDesc')"
      >
        <DkGrid :cols="2" gap="md">
          <DkElevatedCard v-for="item in builtinOutbounds" :key="item.tag">
            <div class="nc-builtin-card__head">
              <div class="nc-builtin-card__title-group">
                <h3>{{ builtinLabel(item.tag) }}</h3>
                <DkText as="code" variant="mono" tone="muted">{{ item.tag }}</DkText>
              </div>
              <DkBadge :tone="item.enabled ? 'success' : 'neutral'" size="sm">
                {{ item.enabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
              </DkBadge>
            </div>
            <p class="nc-builtin-card__desc">{{ builtinDesc(item.tag, item.detail) }}</p>
            <div class="nc-builtin-card__foot">
              <div class="nc-builtin-card__meta">
                <DkTrafficPill
                  compact
                  :up-bytes="lookupOutboundTraffic([item.tag]).upBytes"
                  :down-bytes="lookupOutboundTraffic([item.tag]).downBytes"
                />
                <DkBadge v-if="item.tag === 'warp' || item.tag === 'cn-warp'" tone="info" size="sm">
                  {{ t('traffic.egress.nonHijackingBadge') }}
                </DkBadge>
              </div>
              <div class="nc-builtin-card__actions">
                <DkBadge
                  v-if="probeResults[`builtin:${item.tag}`]"
                  :tone="latencyTone(probeResults[`builtin:${item.tag}`]!)"
                  size="sm"
                >
                  {{ latencyLabel(probeResults[`builtin:${item.tag}`]!) }}
                </DkBadge>
                <DkButton
                  v-if="isBuiltinProbeable(item.tag)"
                  variant="tonal"
                  size="sm"
                  icon="activity"
                  :disabled="!item.enabled"
                  :loading="Boolean(probingKeys[`builtin:${item.tag}`])"
                  @click="runBuiltinProbe(item.tag)"
                >
                  {{ t('traffic.egress.testAction') }}
                </DkButton>
                <DkButton
                  v-if="isWarpConfigurable(item.tag)"
                  variant="text"
                  size="sm"
                  icon="sliders"
                  @click="openWarpDrawer(item.tag)"
                >
                  {{ item.tag === 'warp' ? t('traffic.egress.configureWarpAction') : t('traffic.egress.configureCnWarpAction') }}
                </DkButton>
              </div>
            </div>
          </DkElevatedCard>
        </DkGrid>
      </DkSettingGroup>

      <!-- 2. MANAGED OUTBOUNDS & LOAD-BALANCE POOLS -->
      <DkSettingGroup
        icon="waypoints"
        :title="t('traffic.egress.managedTitle')"
        :description="t('traffic.egress.managedDesc')"
      >
        <template #actions>
          <DkButton variant="filled" size="sm" icon="plus" @click="openCreate">
            {{ t('traffic.egress.addOutbound') }}
          </DkButton>
        </template>

        <DkDataTable
          :rows="upstreamRows"
          :columns="columns"
          row-key="id"
          :loading="overviewQuery.isFetching.value"
          :empty-title="t('traffic.egress.emptyTitle')"
          :empty-description="t('traffic.egress.emptyDesc')"
        >
          <template #cell-name="{ row }">
            <div class="nc-cell-stack">
              <strong>{{ row.upstream.name }}</strong>
              <DkText v-if="row.refCount > 0" as="span" variant="caption" tone="muted">
                {{ t('traffic.egress.refCountHint', { count: row.refCount }) }}
              </DkText>
            </div>
          </template>

          <template #cell-protocol="{ row }">
            <div class="nc-cell-stack">
              <DkBadge :tone="protocolTone(row.upstream.protocol)" size="sm">
                {{ PROTOCOL_LABELS[row.upstream.protocol] ?? row.upstream.protocol }}
              </DkBadge>
              <DkBadge
                v-if="!isPoolProtocol(row.upstream.protocol) && row.hasCredential"
                tone="success"
                size="sm"
              >
                {{ t('traffic.egress.credConfigured') }}
              </DkBadge>
            </div>
          </template>

          <template #cell-endpoint="{ row }">
            <div v-if="isPoolProtocol(row.upstream.protocol)" class="nc-cell-stack">
              <DkBadge tone="info" size="sm">
                {{ t('traffic.egress.poolMemberCount', { count: row.upstream.members?.length ?? 0 }) }}
              </DkBadge>
            </div>
            <div v-else class="nc-cell-stack">
              <DkText as="code" variant="mono" class="nc-mono-break">
                {{ row.upstream.address }}:{{ row.upstream.port }}
              </DkText>
              <DkText v-if="row.upstream.server_name" as="span" variant="caption" tone="muted" class="nc-mono-break">
                SNI: {{ row.upstream.server_name }}
              </DkText>
            </div>
          </template>

          <template #cell-via="{ row }">
            <div v-if="row.viaChain.length > 0" class="nc-via-chain">
              <DkBadge tone="info" size="sm">
                {{ row.viaChain.join(' → ') }}
              </DkBadge>
            </div>
            <DkText v-else as="span" variant="caption" tone="muted">—</DkText>
          </template>

          <template #cell-traffic="{ row }">
            <DkTrafficPill
              compact
              :up-bytes="lookupOutboundTraffic([upstreamOutboundTag(row.id), `upstream-${row.id}`, row.id]).upBytes"
              :down-bytes="lookupOutboundTraffic([upstreamOutboundTag(row.id), `upstream-${row.id}`, row.id]).downBytes"
            />
          </template>

          <template #cell-probe="{ row }">
            <div v-if="isPoolProtocol(row.upstream.protocol)" class="nc-probe-cell">
              <DkText as="span" variant="caption" tone="muted">{{ t('traffic.egress.probePoolNa') }}</DkText>
            </div>
            <div v-else class="nc-probe-cell">
              <DkButton
                variant="tonal"
                size="sm"
                icon="activity"
                :loading="Boolean(probingKeys[row.id])"
                @click="runProbe(row)"
              >
                {{ t('traffic.egress.testAction') }}
              </DkButton>
              <DkBadge
                v-if="probeResults[row.id]"
                :tone="latencyTone(probeResults[row.id]!)"
                size="sm"
              >
                {{ latencyLabel(probeResults[row.id]!) }}
              </DkBadge>
            </div>
          </template>

          <template #cell-enabled="{ row }">
            <DkSwitch
              :model-value="row.upstream.enabled"
              :disabled="committing"
              :aria-label="row.upstream.name"
              @update:model-value="v => toggleEnabled(row, Boolean(v))"
            />
          </template>

          <template #cell-actions="{ row }">
            <div class="nc-row-actions">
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
                @click="requestDelete(row)"
              />
            </div>
          </template>
        </DkDataTable>
      </DkSettingGroup>

      <!-- 3. HOST ADDRESSES -->
      <DkSettingGroup icon="network" :title="t('traffic.egress.hostTitle')">
        <DkKeyValue
          :columns="2"
          :items="[
            { key: 'ipv4', label: t('traffic.egress.publicIpv4'), value: networkPayload?.ipv4 || overview?.ipv4 || '—', mono: true },
            { key: 'ipv6', label: t('traffic.egress.publicIpv6'), value: networkPayload?.ipv6 || overview?.ipv6 || t('traffic.common.disabled'), mono: true },
          ]"
        />
      </DkSettingGroup>
    </DkAsyncBoundary>

    <UpstreamEditorDrawer
      v-model:open="drawerOpen"
      :editing-id="editingId"
      :initial-value="editingUpstream"
      :upstreams="upstreamsMap"
      :has-stored-credential="editingHasCredential"
      :busy="committing"
      :on-dry-run="runDryRun"
      :on-commit="commitEdits"
    />

    <WarpConfigDrawer
      v-model:open="warpDrawerOpen"
      :mode="warpDrawerMode"
      @saved="refreshAll"
    />

    <DkConfirmDangerDialog
      :open="Boolean(deleteTarget)"
      :title="t('traffic.egress.deleteTitle')"
      :description="t('traffic.egress.deleteDesc', { name: deleteTarget?.upstream.name ?? '' })"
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
.nc-cell-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 3px;
  min-width: 0;
}

.nc-mono-break {
  word-break: break-all;
}

.nc-via-chain {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.nc-probe-cell {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-row-actions {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  gap: 4px;
}

.nc-builtin-card__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.nc-builtin-card__title-group {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.nc-builtin-card__title-group h3 {
  margin: 0;
  font-size: var(--dk-text-md);
  font-weight: var(--dk-weight-semibold);
}

.nc-builtin-card__desc {
  margin: 8px 0 12px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
  line-height: 1.5;
}

.nc-builtin-card__foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 10px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}

.nc-builtin-card__meta {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.nc-builtin-card__actions {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
</style>
