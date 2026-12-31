<script setup lang="ts">
import { reportApiErrorToast, useJobTracker, useScopedQuery } from '~/platform/data'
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
  DkTonalRow,
  DkTrafficPill,
  DkWorkPage,
  useToast,
  type DkTableColumn,
} from '~/ui'
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  fetchNetwork,
  fetchTrafficStats,
  testOutbound,
  type EgressProtocol,
  type OutboundProbeResult,
  type TrafficCounterDto,
  type Upstream,
} from '../../api/trafficApi.ts'
import TrafficWorkspaceTabs from '../../components/TrafficWorkspaceTabs.vue'
import UpstreamEditorDrawer from '../../components/UpstreamEditorDrawer.vue'
import {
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
const router = useRouter()
const toast = useToast()
const jobTracker = useJobTracker()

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

const warpEnabled = computed(() =>
  builtinOutbounds.value.some(b => b.tag === 'warp' && b.enabled)
  || Boolean(networkPayload.value?.warp_enabled),
)

const cnWarpEnabled = computed(() =>
  builtinOutbounds.value.some(b => b.tag === 'cn-warp' && b.enabled)
  || Boolean(networkPayload.value?.cn_warp_enabled),
)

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
  for (const rule of Object.values(rulesMap.value)) {
    if (rule.outbound === expectedTag || rule.outbound === `upstream-${targetId}` || rule.outbound === targetId) {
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
  'round-robin': 'Round-Robin',
}

function protocolTone(protocol: EgressProtocol): 'primary' | 'info' | 'neutral' {
  if (protocol === 'round-robin') return 'info'
  if (protocol === 'vless' || protocol === 'hysteria2' || protocol === 'shadowsocks-2022') return 'primary'
  return 'neutral'
}

const columns = computed<DkTableColumn<UpstreamRow>[]>(() => [
  { key: 'name', label: t('traffic.egress.colName'), minWidth: '160px' },
  { key: 'protocol', label: t('traffic.egress.colProtocol'), width: '126px' },
  { key: 'endpoint', label: t('traffic.egress.colEndpoint'), minWidth: '190px' },
  { key: 'via', label: t('traffic.egress.colVia'), minWidth: '120px' },
  { key: 'traffic', label: t('traffic.egress.colTraffic'), width: '150px' },
  { key: 'credential', label: t('traffic.egress.colCredential'), width: '110px' },
  { key: 'probe', label: t('traffic.egress.colProbe'), minWidth: '160px' },
  { key: 'enabled', label: t('traffic.egress.colEnabled'), width: '84px' },
  { key: 'actions', label: t('traffic.egress.colActions'), width: '104px', align: 'right' },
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

// Live connectivity probe state
const probingIds = ref<Record<string, boolean>>({})
const probeResults = ref<Record<string, OutboundProbeResult>>({})

async function runProbe(row: UpstreamRow) {
  if (row.upstream.protocol === 'round-robin') return
  probingIds.value = { ...probingIds.value, [row.id]: true }
  try {
    const task = await testOutbound({ id: row.id })
    const status = await jobTracker.pollJob(task.job, 500, 40)
    const rawResult = status.result as OutboundProbeResult | undefined
    if (rawResult && typeof rawResult.reachable === 'boolean') {
      probeResults.value = { ...probeResults.value, [row.id]: rawResult }
    } else {
      probeResults.value = {
        ...probeResults.value,
        [row.id]: {
          id: row.id,
          address: row.upstream.address,
          port: row.upstream.port,
          reachable: Boolean(status.ok),
          resolved_ip: null,
          latency_ms: null,
          error_code: status.error ?? null,
        },
      }
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    probingIds.value = { ...probingIds.value, [row.id]: false }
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
  if (tag === 'warp') return t('traffic.egress.warpLabel')
  if (tag === 'cn-warp') return t('traffic.egress.cnWarpLabel')
  return tag
}

function builtinDesc(tag: string, fallback: string): string {
  if (tag === 'direct') return t('traffic.egress.builtinDirectDesc')
  if (tag === 'block') return t('traffic.egress.builtinBlockDesc')
  if (tag === 'warp') return t('traffic.egress.warpDesc')
  if (tag === 'cn-warp') return t('traffic.egress.cnWarpDesc')
  return fallback
}
</script>

<template>
  <DkWorkPage wide :title="t('traffic.egress.title')" :description="t('traffic.egress.description')">
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="openCreate">
        {{ t('traffic.egress.addOutbound') }}
      </DkButton>
      <DkButton variant="tonal" icon="sliders" @click="router.push('/config/node?section=warp')">
        {{ t('traffic.egress.configureAction') }}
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

    <TrafficWorkspaceTabs active="egress" />

    <DkAsyncBoundary
      :loading="networkQuery.isFetching.value && overviewQuery.isFetching.value"
      :has-data="Boolean(networkQuery.data.value || overviewQuery.data.value)"
      :resolved="networkQuery.isSuccess.value || overviewQuery.isSuccess.value"
      :error="overviewQuery.error.value ?? networkQuery.error.value"
      show-progress
      @retry="refreshAll"
    >
      <!-- 1. MANAGED OUTBOUNDS & LOAD-BALANCE POOLS -->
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
            <DkBadge :tone="protocolTone(row.upstream.protocol)" size="sm">
              {{ PROTOCOL_LABELS[row.upstream.protocol] ?? row.upstream.protocol }}
            </DkBadge>
          </template>

          <template #cell-endpoint="{ row }">
            <div v-if="row.upstream.protocol === 'round-robin'" class="nc-cell-stack">
              <DkBadge tone="info" size="sm">
                {{ t('traffic.egress.poolMemberCount', { count: row.upstream.members?.length ?? 0 }) }}
              </DkBadge>
            </div>
            <div v-else class="nc-cell-stack">
              <DkText as="code" variant="mono">
                {{ row.upstream.address }}:{{ row.upstream.port }}
              </DkText>
              <DkText v-if="row.upstream.server_name" as="span" variant="caption" tone="muted">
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

          <template #cell-credential="{ row }">
            <DkText v-if="row.upstream.protocol === 'round-robin'" as="span" variant="caption" tone="muted">
              —
            </DkText>
            <DkBadge v-else :tone="row.hasCredential ? 'success' : 'neutral'" size="sm">
              {{ row.hasCredential ? t('traffic.egress.credConfigured') : t('traffic.egress.credUnconfigured') }}
            </DkBadge>
          </template>

          <template #cell-probe="{ row }">
            <div v-if="row.upstream.protocol === 'round-robin'" class="nc-probe-cell">
              <DkText as="span" variant="caption" tone="muted">{{ t('traffic.egress.probePoolNa') }}</DkText>
            </div>
            <div v-else class="nc-probe-cell">
              <DkButton
                variant="tonal"
                size="sm"
                icon="activity"
                :loading="Boolean(probingIds[row.id])"
                @click="runProbe(row)"
              >
                {{ t('traffic.egress.testAction') }}
              </DkButton>
              <DkBadge
                v-if="probeResults[row.id]"
                :tone="probeResults[row.id]!.reachable ? 'success' : 'danger'"
                size="sm"
              >
                {{
                  probeResults[row.id]!.reachable
                    ? `${probeResults[row.id]!.latency_ms ?? 0} ms${probeResults[row.id]!.resolved_ip ? ` · ${probeResults[row.id]!.resolved_ip}` : ''}`
                    : t('traffic.egress.probeUnreachable')
                }}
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

      <!-- 2. ISOLATED WARP & CN-WARP STATUS CARDS -->
      <DkGrid :cols="2" gap="md" class="nc-warp-cards">
        <DkElevatedCard>
          <div class="nc-warp-card__head">
            <div class="nc-warp-card__title-group">
              <h3>{{ t('traffic.egress.warpCardTitle') }}</h3>
              <DkBadge :tone="warpEnabled ? 'success' : 'neutral'" size="sm">
                {{ warpEnabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
              </DkBadge>
            </div>
            <DkTrafficPill
              compact
              :up-bytes="lookupOutboundTraffic(['warp']).upBytes"
              :down-bytes="lookupOutboundTraffic(['warp']).downBytes"
            />
          </div>
          <p class="nc-warp-card__desc">{{ t('traffic.egress.warpCardDesc') }}</p>
          <div class="nc-warp-card__foot">
            <DkBadge tone="info" size="sm">{{ t('traffic.egress.nonHijackingBadge') }}</DkBadge>
            <DkButton variant="text" size="sm" icon="sliders" @click="router.push('/config/node?section=warp')">
              {{ t('traffic.egress.configureWarpAction') }}
            </DkButton>
          </div>
        </DkElevatedCard>

        <DkElevatedCard>
          <div class="nc-warp-card__head">
            <div class="nc-warp-card__title-group">
              <h3>{{ t('traffic.egress.cnWarpCardTitle') }}</h3>
              <DkBadge :tone="cnWarpEnabled ? 'success' : 'neutral'" size="sm">
                {{ cnWarpEnabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
              </DkBadge>
            </div>
            <DkTrafficPill
              compact
              :up-bytes="lookupOutboundTraffic(['cn-warp']).upBytes"
              :down-bytes="lookupOutboundTraffic(['cn-warp']).downBytes"
            />
          </div>
          <p class="nc-warp-card__desc">{{ t('traffic.egress.cnWarpCardDesc') }}</p>
          <div class="nc-warp-card__foot">
            <DkBadge tone="info" size="sm">{{ t('traffic.egress.nonHijackingBadge') }}</DkBadge>
            <DkButton variant="text" size="sm" icon="sliders" @click="router.push('/config/node?section=cn_warp')">
              {{ t('traffic.egress.configureCnWarpAction') }}
            </DkButton>
          </div>
        </DkElevatedCard>
      </DkGrid>

      <!-- 3. BUILT-IN SYSTEM OUTBOUNDS -->
      <DkSettingGroup
        icon="shield"
        :title="t('traffic.egress.tunnelTitle')"
        :description="t('traffic.egress.tunnelDesc')"
      >
        <DkTonalRow
          v-for="item in builtinOutbounds"
          :key="item.tag"
          :label="builtinLabel(item.tag)"
          :description="builtinDesc(item.tag, item.detail)"
        >
          <div class="nc-builtin-badges">
            <DkTrafficPill
              compact
              :up-bytes="lookupOutboundTraffic([item.tag]).upBytes"
              :down-bytes="lookupOutboundTraffic([item.tag]).downBytes"
            />
            <DkText as="code" variant="mono" tone="muted">{{ item.tag }}</DkText>
            <DkBadge :tone="item.enabled ? 'success' : 'neutral'" size="sm">
              {{ item.enabled ? t('traffic.common.enabled') : t('traffic.common.disabled') }}
            </DkBadge>
          </div>
        </DkTonalRow>
      </DkSettingGroup>

      <!-- 3. HOST ADDRESSES & LISTENING PORTS -->
      <DkSettingGroup icon="network" :title="t('traffic.egress.hostTitle')">
        <DkKeyValue
          :columns="3"
          :items="[
            { key: 'ipv4', label: t('traffic.egress.publicIpv4'), value: networkPayload?.ipv4 || overview?.ipv4 || '—', mono: true },
            { key: 'ipv6', label: t('traffic.egress.publicIpv6'), value: networkPayload?.ipv6 || overview?.ipv6 || t('traffic.common.disabled'), mono: true },
            { key: 'http', label: t('traffic.egress.httpPort'), value: String(networkPayload?.ports?.http ?? 80), mono: true },
            { key: 'https', label: t('traffic.egress.httpsPort'), value: String(networkPayload?.ports?.https ?? 443), mono: true },
            { key: 'reality', label: t('traffic.egress.realityPort'), value: String(networkPayload?.ports?.reality ?? 8443), mono: true },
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
  gap: 2px;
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

.nc-builtin-badges {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.nc-warp-cards {
  margin-block: 4px;
}

.nc-warp-card__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.nc-warp-card__title-group {
  display: flex;
  align-items: center;
  gap: 8px;
}

.nc-warp-card__title-group h3 {
  margin: 0;
  font-size: var(--dk-text-md);
  font-weight: var(--dk-weight-semibold);
}

.nc-warp-card__desc {
  margin: 8px 0 12px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
  line-height: 1.5;
}

.nc-warp-card__foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 10px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}
</style>
