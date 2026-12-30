<script setup lang="ts">
import { useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { DkExtensionSlot } from '~/platform/shell'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkElevatedCard,
  DkEmptyState,
  DkGrid,
  DkIcon,
  DkKeyValue,
  DkMeter,
  DkSettingGroup,
  DkStatCard,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { fetchOverview } from '../api/overviewApi.ts'

const { t, formatBytes } = useConsoleI18n()
const router = useRouter()

const query = useScopedQuery({
  queryKey: ['nodectl', 'overview'],
  queryFn: fetchOverview,
  refetchInterval: 10_000,
})

const data = computed(() => query.data.value)

const cpuPct = computed(() => Math.min(100, Math.max(0, Math.round(data.value?.telemetry.cpu_percent ?? 0))))
const memPct = computed(() => {
  const s = data.value?.telemetry
  if (!s || !s.memory_total_bytes) return 0
  return Math.min(100, Math.round((s.memory_used_bytes / s.memory_total_bytes) * 100))
})
const diskPct = computed(() => {
  const s = data.value?.telemetry
  if (!s || !s.disk_total_bytes) return 0
  return Math.min(100, Math.round((s.disk_used_bytes / s.disk_total_bytes) * 100))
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
  const s = data.value?.telemetry
  if (!s) return '—'
  return `↓ ${formatBytes(s.net_rx_bytes_per_sec)}/s · ↑ ${formatBytes(s.net_tx_bytes_per_sec)}/s`
})
const uptimeFormatted = computed(() => {
  const secs = data.value?.telemetry.uptime_seconds ?? 0
  if (!secs) return '—'
  const days = Math.floor(secs / 86400)
  const hours = Math.floor((secs % 86400) / 3600)
  const mins = Math.floor((secs % 3600) / 60)
  return days > 0 ? `${days}d ${hours}h ${mins}m` : `${hours}h ${mins}m`
})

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
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('overview.page.refresh') }}
      </DkButton>
      <DkButton variant="filled" icon="download" @click="router.push('/access/clients-export')">
        {{ t('overview.quick.exportAction') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkGrid :cols="4" gap="md">
        <DkStatCard
          :label="t('overview.kpi.status')"
          :value="data?.healthy ? t('overview.kpi.healthy') : t('overview.kpi.undeployed')"
          :tone="data?.healthy ? 'success' : 'warning'"
        />
        <DkStatCard
          :label="t('overview.kpi.preset')"
          :value="data?.preset || 'generic'"
        />
        <DkStatCard
          :label="t('overview.kpi.cpu')"
          :value="data ? `${data.telemetry.cpu_percent.toFixed(1)}%` : '—'"
        />
        <DkStatCard
          :label="t('overview.kpi.memory')"
          :value="memSummary"
        />
      </DkGrid>

      <DkExtensionSlot point-id="overview.kpi.cards@1" layout="grid" />

      <div class="nc-overview-grid">
        <DkSettingGroup
          icon="activity"
          :title="t('overview.detail.telemetryTitle')"
          :description="t('overview.detail.telemetryDesc', { uptime: uptimeFormatted })"
        >
          <div class="nc-meters">
            <DkMeter :label="t('overview.kpi.cpu')" :value="cpuPct" :value-text="`${cpuPct}%`" :max="100" />
            <DkMeter :label="`${t('overview.kpi.memory')} (${memSummary})`" :value="memPct" :value-text="`${memPct}%`" :max="100" />
            <DkMeter :label="`${t('overview.detail.disk')} (${diskSummary})`" :value="diskPct" :value-text="`${diskPct}%`" :max="100" />
          </div>
          <DkKeyValue
            :columns="2"
            :items="[
              { key: 'version', label: t('overview.detail.version'), value: data?.version || '—', mono: true },
              { key: 'release', label: t('overview.detail.release'), value: data?.deployed_release?.slice(0, 16) || t('overview.kpi.undeployed'), mono: true },
              { key: 'network', label: t('overview.detail.network'), value: netSummary, tabular: true },
              { key: 'uptime', label: t('overview.detail.uptime'), value: uptimeFormatted, tabular: true },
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
              <DkBadge :tone="svc.active ? 'success' : svc.active_state === 'failed' ? 'danger' : 'warning'" size="sm">
                {{ serviceStateLabel(svc.active_state) }}
              </DkBadge>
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
  </DkWorkPage>
</template>

<style scoped>
.nc-overview-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 16px;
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
