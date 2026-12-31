<script setup lang="ts">
import { reportApiErrorToast, useJobTracker, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { DkExtensionSlot } from '~/platform/shell'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkConfirmDangerDialog,
  DkElevatedCard,
  DkEmptyState,
  DkGrid,
  DkIcon,
  DkKeyValue,
  DkMeter,
  DkSegmentedControl,
  DkSettingGroup,
  DkSparkline,
  DkStatCard,
  DkTonalRow,
  DkTrafficPill,
  DkWorkPage,
  formatBytesCompact,
  useToast,
  type DkSparklineTone,
} from '~/ui'
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  fetchNodeSetupStatus,
  fetchOverview,
  fetchOverviewTelemetry,
  fetchTrafficStats,
  resetTrafficStats,
  restartService,
  triggerRecovery,
  type OverviewResponse,
  type TelemetryRange,
} from '../api/overviewApi.ts'

const { t, formatBytes } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const jobTracker = useJobTracker()

const telemetryRange = ref<TelemetryRange>('10m')
const telemetryRangeOptions = computed(() => [
  { value: '10m', label: t('overview.telemetry.range10m') },
  { value: '24h', label: t('overview.telemetry.range24h') },
  { value: '7d', label: t('overview.telemetry.range7d') },
])

const query = useScopedQuery({
  queryKey: ['nodectl', 'overview'],
  queryFn: fetchOverview,
  refetchInterval: 10_000,
})

const telemetryQuery = useScopedQuery({
  queryKey: () => ['nodectl', 'overview-telemetry', telemetryRange.value],
  queryFn: () => fetchOverviewTelemetry(telemetryRange.value),
  refetchInterval: 5000,
  staleTime: 4000,
})

const trafficStatsQuery = useScopedQuery({
  queryKey: ['nodectl', 'overview-traffic-stats'],
  queryFn: fetchTrafficStats,
  refetchInterval: 10_000,
})

const setupStatusQuery = useScopedQuery({
  queryKey: ['nodectl', 'overview-setup-status'],
  queryFn: fetchNodeSetupStatus,
  localOnly: true,
  refetchInterval: 30_000,
})

const data = computed(() => query.data.value)
const trafficStats = computed(() => trafficStatsQuery.data.value)
const samples = computed(() => telemetryQuery.data.value?.samples ?? [])
const latestSample = computed(() =>
  samples.value.length > 0 ? samples.value[samples.value.length - 1] : null,
)
const sampleIntervalSecs = computed(() => telemetryQuery.data.value?.interval_secs ?? 5)

const recoveryRequired = computed(() => {
  if (setupStatusQuery.data.value?.phase === 'recovery_required') return true
  const raw = data.value as (OverviewResponse & { recovery_required?: boolean; node_phase?: string }) | undefined
  return Boolean(raw?.recovery_required) || raw?.node_phase === 'recovery_required'
})

const recovering = ref(false)
async function onRecoverTransaction() {
  recovering.value = true
  try {
    await triggerRecovery()
    toast.success(t('overview.recovery.success'))
    await Promise.all([query.refetch(), setupStatusQuery.refetch()])
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    recovering.value = false
  }
}

const resetStatsDialogOpen = ref(false)
const resettingStats = ref(false)
async function confirmResetTrafficStats() {
  resettingStats.value = true
  try {
    await resetTrafficStats({ scope: 'all' })
    resetStatsDialogOpen.value = false
    toast.success(t('overview.traffic.resetSuccess'))
    await trafficStatsQuery.refetch()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    resettingStats.value = false
  }
}

const restartTarget = ref<string | null>(null)
const restartingService = ref(false)
async function confirmRestartService() {
  if (!restartTarget.value) return
  const name = restartTarget.value
  restartingService.value = true
  try {
    const task = await restartService(name)
    restartTarget.value = null
    void jobTracker.pollJob(task.job)
    toast.success(t('overview.services.restartSubmitted', { name }))
    await query.refetch()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    restartingService.value = false
  }
}

function seriesStats(values: readonly number[]): { avg: number; peak: number } {
  if (values.length === 0) return { avg: 0, peak: 0 }
  let sum = 0
  let peak = values[0] ?? 0
  for (const v of values) {
    sum += v
    if (v > peak) peak = v
  }
  return { avg: sum / values.length, peak }
}

function pctTone(pct: number, base: DkSparklineTone = 'primary'): DkSparklineTone {
  if (pct >= 85) return 'danger'
  if (pct >= 70) return 'warning'
  return base
}

const cpuPct = computed(() => {
  const raw = latestSample.value?.cpu_pct ?? data.value?.telemetry.cpu_percent ?? 0
  return Math.min(100, Math.max(0, Number(raw.toFixed(1))))
})
const memPct = computed(() => {
  if (latestSample.value) {
    return Math.min(100, Math.max(0, Number(latestSample.value.mem_pct.toFixed(1))))
  }
  const s = data.value?.telemetry
  if (!s || !s.memory_total_bytes) return 0
  return Math.min(100, Number(((s.memory_used_bytes / s.memory_total_bytes) * 100).toFixed(1)))
})
const swapPct = computed(() => {
  const raw = latestSample.value?.swap_pct ?? 0
  return Math.min(100, Math.max(0, Number(raw.toFixed(1))))
})
const diskPct = computed(() => {
  if (latestSample.value) {
    return Math.min(100, Math.max(0, Number(latestSample.value.disk_pct.toFixed(1))))
  }
  const s = data.value?.telemetry
  if (!s || !s.disk_total_bytes) return 0
  return Math.min(100, Number(((s.disk_used_bytes / s.disk_total_bytes) * 100).toFixed(1)))
})

const cpuSeries = computed(() =>
  samples.value.length > 0 ? samples.value.map(s => s.cpu_pct) : [cpuPct.value],
)
const memSeries = computed(() =>
  samples.value.length > 0 ? samples.value.map(s => s.mem_pct) : [memPct.value],
)
const swapSeries = computed(() =>
  samples.value.length > 0 ? samples.value.map(s => s.swap_pct) : [swapPct.value],
)
const diskSeries = computed(() =>
  samples.value.length > 0 ? samples.value.map(s => s.disk_pct) : [diskPct.value],
)

const cpuStats = computed(() => seriesStats(cpuSeries.value))
const memStats = computed(() => seriesStats(memSeries.value))
const swapStats = computed(() => seriesStats(swapSeries.value))
const diskStats = computed(() => seriesStats(diskSeries.value))

const netRxSeries = computed(() =>
  samples.value.length > 0
    ? samples.value.map(s => s.net_rx_bps)
    : [data.value?.telemetry.net_rx_bytes_per_sec ?? 0],
)
const netTxSeries = computed(() =>
  samples.value.length > 0
    ? samples.value.map(s => s.net_tx_bps)
    : [data.value?.telemetry.net_tx_bytes_per_sec ?? 0],
)
const netRxNow = computed(() =>
  latestSample.value?.net_rx_bps ?? data.value?.telemetry.net_rx_bytes_per_sec ?? 0,
)
const netTxNow = computed(() =>
  latestSample.value?.net_tx_bps ?? data.value?.telemetry.net_tx_bytes_per_sec ?? 0,
)
const netRxStats = computed(() => seriesStats(netRxSeries.value))
const netTxStats = computed(() => seriesStats(netTxSeries.value))

const tcpSeries = computed(() =>
  samples.value.length > 0 ? samples.value.map(s => s.tcp_conns) : [0],
)
const udpSeries = computed(() =>
  samples.value.length > 0 ? samples.value.map(s => s.udp_conns) : [0],
)
const tcpNow = computed(() => latestSample.value?.tcp_conns ?? 0)
const udpNow = computed(() => latestSample.value?.udp_conns ?? 0)
const tcpStats = computed(() => seriesStats(tcpSeries.value))
const udpStats = computed(() => seriesStats(udpSeries.value))

const totalTrafficFormatted = computed(() => {
  const s = trafficStats.value
  if (!s) return '0 B'
  return formatBytesCompact(s.total_up_bytes + s.total_down_bytes)
})

const memSummary = computed(() => {
  const s = data.value?.telemetry
  if (!s) return '—'
  return `${formatBytes(s.memory_used_bytes)} / ${formatBytes(s.memory_total_bytes)}`
})
const diskSummary = computed(() => {
  const s = data.value?.telemetry
  if (!s) return '—'
  return `${formatBytes(s.disk_used_bytes)} / ${formatBytes(s.disk_total_bytes)}`
})
const netSummary = computed(() => {
  return `↓ ${formatBytes(netRxNow.value)}/s · ↑ ${formatBytes(netTxNow.value)}/s`
})
const uptimeFormatted = computed(() => {
  const secs = data.value?.telemetry.uptime_seconds ?? 0
  if (!secs) return '—'
  const days = Math.floor(secs / 86400)
  const hours = Math.floor((secs % 86400) / 3600)
  const mins = Math.floor((secs % 3600) / 60)
  return days > 0 ? `${days}d ${hours}h ${mins}m` : `${hours}h ${mins}m`
})

function refreshAll() {
  void query.refetch()
  void telemetryQuery.refetch()
  void trafficStatsQuery.refetch()
  void setupStatusQuery.refetch()
}

function serviceStateLabel(state: string): string {
  switch (state) {
    case 'active':
      return t('overview.services.stateActive')
    case 'inactive':
      return t('overview.services.stateInactive')
    case 'failed':
      return t('overview.services.stateFailed')
    case 'activating':
    case 'reloading':
      return t('overview.services.stateActivating')
    default:
      return state
  }
}

function serviceSubDescription(activeState: string, subState?: string | null): string | undefined {
  if (!subState) return undefined
  if (activeState === 'active' && subState === 'running') return undefined
  if (activeState === 'inactive' && subState === 'dead') return undefined
  if (subState === activeState) return undefined
  return subState
}

function checkComponentLabel(component: string): string {
  switch (component) {
    case 'configuration':
      return t('overview.checks.compConfig')
    case 'tls_certificate':
      return t('overview.checks.compTls')
    case 'share':
      return t('overview.checks.compShare')
    case 'egress':
      return t('overview.checks.compEgress')
    case 'cn-warp':
    case 'cn_warp':
      return t('overview.checks.compCnWarp')
    case 'web-services':
    case 'web_services':
      return t('overview.checks.compWebServices')
    case 'proxy-access':
    case 'proxy_access':
      return t('overview.checks.compProxyAccess')
    case 'fleet':
      return t('overview.checks.compFleet')
    case 'deploy':
      return t('overview.checks.compDeploy')
    case 'catalogue':
      return t('overview.checks.compCatalogue')
    default:
      if (component.startsWith('service:')) {
        return t('overview.checks.compService', { name: component.slice('service:'.length) })
      }
      return component
  }
}
</script>

<template>
  <DkWorkPage :title="t('overview.page.title')" :description="t('overview.page.description')">
    <template #actions>
      <DkSegmentedControl
        :model-value="telemetryRange"
        :options="telemetryRangeOptions"
        :label="t('overview.telemetry.rangeLabel')"
        @update:model-value="val => { telemetryRange = val as TelemetryRange }"
      />
      <DkButton
        variant="tonal"
        icon="refresh-cw"
        :loading="query.isFetching.value || telemetryQuery.isFetching.value || trafficStatsQuery.isFetching.value"
        @click="refreshAll"
      >
        {{ t('overview.page.refresh') }}
      </DkButton>
      <DkButton variant="filled" icon="download" @click="router.push('/access/clients-export')">
        {{ t('overview.quick.exportAction') }}
      </DkButton>
    </template>

    <DkBanner
      v-if="recoveryRequired"
      tone="danger"
      :title="t('overview.recovery.title')"
      :description="t('overview.recovery.desc')"
    >
      <template #actions>
        <DkButton
          variant="filled"
          size="sm"
          icon="rotate-ccw"
          :loading="recovering"
          @click="onRecoverTransaction"
        >
          {{ t('overview.recovery.action') }}
        </DkButton>
      </template>
    </DkBanner>

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="refreshAll"
    >
      <DkGrid :cols="4" gap="md">
        <DkStatCard
          :label="t('overview.kpi.status')"
          :value="data?.healthy ? t('overview.kpi.healthy') : t('overview.kpi.undeployed')"
          :tone="data?.healthy ? 'success' : 'warning'"
        />
        <DkStatCard
          :label="t('overview.kpi.onlineDevices')"
          :value="String(trafficStats?.online_devices ?? 0)"
          :tone="(trafficStats?.online_devices ?? 0) > 0 ? 'primary' : 'default'"
        />
        <DkStatCard
          :label="t('overview.detail.version')"
          :value="data?.version ? `v${data.version}` : '—'"
        />
        <DkStatCard
          :label="t('overview.detail.uptime')"
          :value="uptimeFormatted"
        />
      </DkGrid>

      <DkSettingGroup
        v-if="trafficStats"
        icon="activity"
        :title="t('overview.traffic.title')"
        :description="t('overview.traffic.desc')"
      >
        <template #badge>
          <DkBadge :tone="trafficStats.online_devices > 0 ? 'success' : 'neutral'" size="sm">
            {{ t('overview.traffic.onlineBadge', { count: String(trafficStats.online_devices) }) }}
          </DkBadge>
        </template>
        <template #actions>
          <DkButton
            variant="tonal"
            size="sm"
            icon="rotate-ccw"
            :loading="resettingStats"
            @click="resetStatsDialogOpen = true"
          >
            {{ t('overview.traffic.resetAction') }}
          </DkButton>
        </template>
        <div class="nc-traffic-bar">
          <DkTrafficPill
            :up-bytes="trafficStats.total_up_bytes"
            :down-bytes="trafficStats.total_down_bytes"
            :online="trafficStats.online_devices > 0"
          />
          <span class="nc-traffic-total dk-tabular">
            {{ t('overview.traffic.totalTransferred', { total: totalTrafficFormatted }) }}
          </span>
        </div>
      </DkSettingGroup>

      <DkGrid :cols="4" gap="md">
        <DkElevatedCard padding="md" class="nc-gauge-card">
          <div class="nc-gauge-card__head">
            <span class="nc-gauge-card__label">{{ t('overview.kpi.cpu') }}</span>
            <span class="nc-gauge-card__value dk-tabular">{{ cpuPct.toFixed(1) }}%</span>
          </div>
          <DkSparkline
            :data="cpuSeries"
            :min="0"
            :max="100"
            :tone="pctTone(cpuPct, 'primary')"
            size="compact"
            show-mean
            :aria-label="t('overview.kpi.cpu')"
          />
          <div class="nc-gauge-card__foot dk-tabular">
            <span>{{ t('overview.telemetry.avgPeak', { avg: `${cpuStats.avg.toFixed(1)}%`, peak: `${cpuStats.peak.toFixed(1)}%` }) }}</span>
          </div>
        </DkElevatedCard>

        <DkElevatedCard padding="md" class="nc-gauge-card">
          <div class="nc-gauge-card__head">
            <span class="nc-gauge-card__label">{{ t('overview.kpi.memory') }}</span>
            <span class="nc-gauge-card__value dk-tabular">{{ memPct.toFixed(1) }}%</span>
          </div>
          <DkSparkline
            :data="memSeries"
            :min="0"
            :max="100"
            :tone="pctTone(memPct, 'success')"
            size="compact"
            show-mean
            :aria-label="t('overview.kpi.memory')"
          />
          <div class="nc-gauge-card__foot dk-tabular">
            <span>{{ memSummary }}</span>
            <span>{{ t('overview.telemetry.peakShort', { peak: `${memStats.peak.toFixed(1)}%` }) }}</span>
          </div>
        </DkElevatedCard>

        <DkElevatedCard padding="md" class="nc-gauge-card">
          <div class="nc-gauge-card__head">
            <span class="nc-gauge-card__label">{{ t('overview.telemetry.swap') }}</span>
            <span class="nc-gauge-card__value dk-tabular">{{ swapPct.toFixed(1) }}%</span>
          </div>
          <DkSparkline
            :data="swapSeries"
            :min="0"
            :max="100"
            :tone="pctTone(swapPct, 'info')"
            size="compact"
            show-mean
            :aria-label="t('overview.telemetry.swap')"
          />
          <div class="nc-gauge-card__foot dk-tabular">
            <span>{{ t('overview.telemetry.avgPeak', { avg: `${swapStats.avg.toFixed(1)}%`, peak: `${swapStats.peak.toFixed(1)}%` }) }}</span>
          </div>
        </DkElevatedCard>

        <DkElevatedCard padding="md" class="nc-gauge-card">
          <div class="nc-gauge-card__head">
            <span class="nc-gauge-card__label">{{ t('overview.detail.disk') }}</span>
            <span class="nc-gauge-card__value dk-tabular">{{ diskPct.toFixed(1) }}%</span>
          </div>
          <DkSparkline
            :data="diskSeries"
            :min="0"
            :max="100"
            :tone="pctTone(diskPct, 'warning')"
            size="compact"
            show-mean
            :aria-label="t('overview.detail.disk')"
          />
          <div class="nc-gauge-card__foot dk-tabular">
            <span>{{ diskSummary }}</span>
            <span>{{ t('overview.telemetry.peakShort', { peak: `${diskStats.peak.toFixed(1)}%` }) }}</span>
          </div>
        </DkElevatedCard>
      </DkGrid>

      <div class="nc-overview-grid">
        <DkSettingGroup
          icon="activity"
          :title="t('overview.telemetry.networkTitle')"
          :description="t('overview.telemetry.sampleWindow', { count: String(samples.length), interval: String(sampleIntervalSecs) })"
        >
          <template #badge>
            <div class="nc-chart-legend dk-tabular">
              <DkBadge tone="primary" size="sm">↓ {{ formatBytes(netRxNow) }}/s</DkBadge>
              <DkBadge tone="success" size="sm">↑ {{ formatBytes(netTxNow) }}/s</DkBadge>
            </div>
          </template>
          <DkSparkline
            :data="netRxSeries"
            :secondary-data="netTxSeries"
            tone="primary"
            secondary-tone="success"
            size="chart"
            :min="0"
            :aria-label="t('overview.telemetry.networkTitle')"
          />
          <div class="nc-chart-foot dk-tabular">
            <span>{{ t('overview.telemetry.rxPeak', { value: `${formatBytes(netRxStats.peak)}/s` }) }}</span>
            <span>{{ t('overview.telemetry.txPeak', { value: `${formatBytes(netTxStats.peak)}/s` }) }}</span>
          </div>
        </DkSettingGroup>

        <DkSettingGroup
          icon="network"
          :title="t('overview.telemetry.socketsTitle')"
          :description="t('overview.telemetry.socketsDesc')"
        >
          <template #badge>
            <div class="nc-chart-legend dk-tabular">
              <DkBadge tone="info" size="sm">TCP {{ tcpNow }}</DkBadge>
              <DkBadge tone="warning" size="sm">UDP {{ udpNow }}</DkBadge>
            </div>
          </template>
          <DkSparkline
            :data="tcpSeries"
            :secondary-data="udpSeries"
            tone="info"
            secondary-tone="warning"
            size="chart"
            :min="0"
            :aria-label="t('overview.telemetry.socketsTitle')"
          />
          <div class="nc-chart-foot dk-tabular">
            <span>{{ t('overview.telemetry.tcpPeak', { value: String(Math.round(tcpStats.peak)) }) }}</span>
            <span>{{ t('overview.telemetry.udpPeak', { value: String(Math.round(udpStats.peak)) }) }}</span>
          </div>
        </DkSettingGroup>
      </div>

      <DkExtensionSlot point-id="overview.kpi.cards@1" layout="grid" />

      <div class="nc-overview-grid">
        <DkSettingGroup
          icon="activity"
          :title="t('overview.detail.telemetryTitle')"
          :description="t('overview.detail.telemetryDesc', { uptime: uptimeFormatted })"
        >
          <div class="nc-meters">
            <DkMeter :label="t('overview.kpi.cpu')" :value="Math.round(cpuPct)" :value-text="`${cpuPct.toFixed(1)}%`" :max="100" />
            <DkMeter :label="`${t('overview.kpi.memory')} (${memSummary})`" :value="Math.round(memPct)" :value-text="`${memPct.toFixed(1)}%`" :max="100" />
            <DkMeter :label="`${t('overview.detail.disk')} (${diskSummary})`" :value="Math.round(diskPct)" :value-text="`${diskPct.toFixed(1)}%`" :max="100" />
          </div>
          <DkKeyValue
            :columns="2"
            :items="[
              { key: 'version', label: t('overview.detail.version'), value: data?.version || '—', mono: true },
              { key: 'preset', label: t('overview.kpi.preset'), value: data?.preset || 'generic', mono: true },
              { key: 'release', label: t('overview.detail.release'), value: data?.deployed_release?.slice(0, 16) || t('overview.kpi.undeployed'), mono: true },
              { key: 'network', label: t('overview.detail.network'), value: netSummary, tabular: true },
            ]"
          />
        </DkSettingGroup>

        <DkSettingGroup icon="server" :title="t('overview.services.cardTitle')" :description="t('overview.services.cardDesc')">
          <template #actions>
            <DkButton variant="text" size="sm" @click="router.push('/operations/services')">
              {{ t('overview.page.manageServices') }}
            </DkButton>
          </template>
          <div v-if="data?.services.length" class="nc-svc-list">
            <DkTonalRow
              v-for="svc in data.services"
              :key="svc.name"
              :label="svc.name"
              :description="serviceSubDescription(svc.active_state, svc.sub_state)"
            >
              <div class="nc-svc-actions">
                <DkBadge :tone="svc.active ? 'success' : svc.active_state === 'failed' ? 'danger' : 'warning'" size="sm">
                  {{ serviceStateLabel(svc.active_state) }}
                </DkBadge>
                <DkButton
                  variant="tonal"
                  size="sm"
                  icon="rotate-cw"
                  @click="restartTarget = svc.name"
                >
                  {{ t('overview.services.restartAction') }}
                </DkButton>
              </div>
            </DkTonalRow>
          </div>
          <DkEmptyState
            v-else
            icon="server"
            :title="t('overview.services.emptyTitle')"
            :description="t('overview.services.emptyDesc')"
          />
        </DkSettingGroup>
      </div>

      <DkSettingGroup
        v-if="data?.checks?.length"
        icon="shield-check"
        :title="t('overview.checks.title')"
        :description="t('overview.checks.desc')"
      >
        <div class="nc-svc-list">
          <DkTonalRow
            v-for="chk in data.checks"
            :key="chk.component"
            :label="checkComponentLabel(chk.component)"
            :description="chk.summary"
          >
            <DkBadge :tone="chk.ok ? 'success' : 'warning'" size="sm">
              {{ chk.ok ? t('overview.checks.pass') : t('overview.checks.warn') }}
            </DkBadge>
          </DkTonalRow>
        </div>
      </DkSettingGroup>

      <DkGrid :cols="4" gap="md">
        <DkElevatedCard padding="md" class="nc-quick-card">
          <div class="nc-card-head"><DkIcon name="sliders" :size="18" /><h3>{{ t('overview.quick.nodeConfigTitle') }}</h3></div>
          <p class="nc-quick-desc">{{ t('overview.quick.nodeConfigDesc') }}</p>
          <DkButton variant="tonal" size="sm" @click="router.push('/config/node')">{{ t('overview.quick.nodeConfigAction') }}</DkButton>
        </DkElevatedCard>
        <DkElevatedCard padding="md" class="nc-quick-card">
          <div class="nc-card-head"><DkIcon name="shield-check" :size="18" /><h3>{{ t('overview.quick.dnsTlsTitle') }}</h3></div>
          <p class="nc-quick-desc">{{ t('overview.quick.dnsTlsDesc') }}</p>
          <DkButton variant="tonal" size="sm" @click="router.push('/traffic/dns')">{{ t('overview.quick.dnsTlsAction') }}</DkButton>
        </DkElevatedCard>
        <DkElevatedCard padding="md" class="nc-quick-card">
          <div class="nc-card-head"><DkIcon name="download" :size="18" /><h3>{{ t('overview.quick.exportTitle') }}</h3></div>
          <p class="nc-quick-desc">{{ t('overview.quick.exportDesc') }}</p>
          <DkButton variant="tonal" size="sm" @click="router.push('/access/clients-export')">{{ t('overview.quick.exportAction') }}</DkButton>
        </DkElevatedCard>
        <DkElevatedCard padding="md" class="nc-quick-card">
          <div class="nc-card-head"><DkIcon name="activity" :size="18" /><h3>{{ t('overview.quick.servicesTitle') }}</h3></div>
          <p class="nc-quick-desc">{{ t('overview.quick.servicesDesc') }}</p>
          <DkButton variant="tonal" size="sm" @click="router.push('/operations/services')">{{ t('overview.quick.servicesAction') }}</DkButton>
        </DkElevatedCard>
      </DkGrid>

      <DkExtensionSlot point-id="overview.health.probes@1" layout="stack" />
    </DkAsyncBoundary>

    <DkConfirmDangerDialog
      :open="resetStatsDialogOpen"
      :title="t('overview.traffic.resetDialogTitle')"
      :description="t('overview.traffic.resetDialogDesc')"
      confirm-keyword="reset"
      :require-reason="false"
      :confirm-label="t('overview.traffic.resetAction')"
      :cancel-label="t('overview.services.cancel')"
      :loading="resettingStats"
      @update:open="v => { resetStatsDialogOpen = v }"
      @confirm="confirmResetTrafficStats"
    />

    <DkConfirmDangerDialog
      :open="Boolean(restartTarget)"
      :title="t('overview.services.restartDialogTitle')"
      :description="t('overview.services.restartDialogDesc', { name: restartTarget ?? '' })"
      :confirm-keyword="restartTarget ?? 'restart'"
      :require-reason="false"
      :confirm-label="t('overview.services.restartAction')"
      :cancel-label="t('overview.services.cancel')"
      :loading="restartingService"
      @update:open="v => { if (!v) restartTarget = null }"
      @confirm="confirmRestartService"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-overview-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 16px;
}
.nc-traffic-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
}
.nc-traffic-total {
  font-size: var(--dk-text-sm);
  font-weight: var(--dk-weight-medium);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-gauge-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
}
.nc-gauge-card__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
}
.nc-gauge-card__label {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-medium);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-gauge-card__value {
  font-size: var(--dk-text-lg);
  font-weight: var(--dk-weight-bold);
  color: var(--md-sys-color-on-surface);
}
.nc-gauge-card__foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-chart-legend {
  display: flex;
  align-items: center;
  gap: 6px;
}
.nc-chart-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 8px;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-meters {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-bottom: 14px;
}
.nc-card-head {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nc-card-head h3 {
  margin: 0;
  font-size: 1rem;
  font-weight: 600;
  flex: 1;
}
.nc-svc-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-svc-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nc-quick-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.nc-quick-desc {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
  flex: 1;
}
</style>
