<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { HighSecSessionBanner } from '~/platform/auth'
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkCodeBlock,
  DkEmptyState,
  DkSelect,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import {
  fetchDiagnosticLogs,
  runDiagnosticProbe,
  type DiagnosticProbeKind,
  type DiagnosticProbeResult,
  type DiagnosticSuiteReport,
} from '../../api/operationsApi.ts'

const { t, formatDateTime } = useConsoleI18n()
const toast = useToast()

const selectedSource = ref('journal:nodectl-admin')
const selectedLines = ref('150')
const runningProbe = ref<DiagnosticProbeKind | null>(null)
const lastSuite = ref<DiagnosticSuiteReport | null>(null)
const expandedProbes = ref<Record<string, boolean>>({})

const logsQuery = useQuery({
  queryKey: computed(() => ['nodectl', 'diag-logs', selectedSource.value, selectedLines.value]),
  queryFn: () => fetchDiagnosticLogs(selectedSource.value, Number(selectedLines.value) || 150),
})

const sourceOptions = computed(() => {
  const list = logsQuery.data.value?.available_sources ?? [
    'journal:nodectl-admin',
    'journal:nginx',
    'journal:xray',
    'journal:nodectl-share',
    'journal:cutover',
    'journal:self-update',
    'file:nginx-error',
    'file:xray-error',
  ]
  return list.map(src => ({ value: src, label: src }))
})

const lineOptions = [
  { value: '100', label: '100' },
  { value: '150', label: '150' },
  { value: '300', label: '300' },
  { value: '500', label: '500' },
]

const logText = computed(() => (logsQuery.data.value?.lines ?? []).join('\n'))

const PROBES: readonly { kind: DiagnosticProbeKind; labelKey: string }[] = [
  { kind: 'host_info', labelKey: 'operations.diagnostics.probeHostInfo' },
  { kind: 'systemd_units', labelKey: 'operations.diagnostics.probeSystemdUnits' },
  { kind: 'listeners', labelKey: 'operations.diagnostics.probeListeners' },
  { kind: 'routes', labelKey: 'operations.diagnostics.probeRoutes' },
  { kind: 'tls_certs', labelKey: 'operations.diagnostics.probeTlsCerts' },
  { kind: 'config_test', labelKey: 'operations.diagnostics.probeConfigTest' },
  { kind: 'live_handshake', labelKey: 'operations.diagnostics.probeLiveHandshake' },
  { kind: 'unit_files', labelKey: 'operations.diagnostics.probeUnitFiles' },
  { kind: 'apt_repos', labelKey: 'operations.diagnostics.probeAptRepos' },
]

async function onRunProbe(kind: DiagnosticProbeKind) {
  runningProbe.value = kind
  try {
    const report = await runDiagnosticProbe(kind)
    lastSuite.value = report
    const nextExpanded: Record<string, boolean> = {}
    for (const item of report.results) {
      nextExpanded[item.probe] = !item.ok || report.results.length === 1
    }
    expandedProbes.value = nextExpanded
    if (report.ok) {
      toast.success(t('operations.diagnostics.probeSuccessToast'))
    } else {
      toast.warning(t('operations.diagnostics.probeWarningToast'))
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    runningProbe.value = null
  }
}

function toggleExpanded(probe: string) {
  expandedProbes.value = {
    ...expandedProbes.value,
    [probe]: !expandedProbes.value[probe],
  }
}

function formatProbeOutput(item: DiagnosticProbeResult): string {
  const parts: string[] = []
  if (item.stdout.trim()) parts.push(item.stdout.trim())
  if (item.stderr.trim()) parts.push(`--- stderr ---\n${item.stderr.trim()}`)
  return parts.join('\n\n')
}
</script>

<template>
  <DkWorkPage
    :title="t('operations.diagnostics.title')"
    :description="t('operations.diagnostics.description')"
  >
    <template #actions>
      <DkButton
        variant="filled"
        icon="activity"
        :loading="runningProbe === 'full_smoke'"
        :disabled="Boolean(runningProbe)"
        @click="onRunProbe('full_smoke')"
      >
        {{ t('operations.diagnostics.runFullSmokeAction') }}
      </DkButton>
      <DkButton
        variant="tonal"
        icon="refresh-cw"
        :loading="logsQuery.isFetching.value"
        @click="logsQuery.refetch()"
      >
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>

    <HighSecSessionBanner />

    <DkSettingGroup
      icon="terminal"
      :title="t('operations.diagnostics.probesTitle')"
      :description="t('operations.diagnostics.probesDesc')"
    >
      <template v-if="lastSuite" #badge>
        <DkBadge :tone="lastSuite.ok ? 'success' : 'danger'" size="sm">
          {{ lastSuite.ok ? t('operations.diagnostics.suiteOk') : t('operations.diagnostics.suiteFailed') }}
        </DkBadge>
      </template>

      <div class="nc-probe-grid">
        <DkButton
          v-for="item in PROBES"
          :key="item.kind"
          variant="tonal"
          size="sm"
          :loading="runningProbe === item.kind"
          :disabled="Boolean(runningProbe)"
          @click="onRunProbe(item.kind)"
        >
          {{ t(item.labelKey) }}
        </DkButton>
      </div>

      <DkBanner
        v-if="lastSuite"
        :tone="lastSuite.ok ? 'success' : 'warning'"
        :title="t('operations.diagnostics.lastRunSummary', { time: formatDateTime(lastSuite.ran_at * 1000) })"
      />

      <div v-if="lastSuite?.results.length" class="nc-probe-results">
        <div v-for="res in lastSuite.results" :key="res.probe" class="nc-probe-card">
          <DkTonalRow
            :label="res.probe"
            :description="`${res.summary} · ${res.duration_ms} ms (exit ${res.exit_code})`"
          >
            <div class="nc-row-actions">
              <DkBadge :tone="res.ok ? 'success' : 'danger'" size="sm">
                {{ res.ok ? t('operations.diagnostics.passBadge') : t('operations.diagnostics.failBadge') }}
              </DkBadge>
              <DkButton
                v-if="formatProbeOutput(res)"
                variant="text"
                size="sm"
                @click="toggleExpanded(res.probe)"
              >
                {{ expandedProbes[res.probe] ? t('operations.diagnostics.hideOutput') : t('operations.diagnostics.showOutput') }}
              </DkButton>
            </div>
          </DkTonalRow>
          <DkCodeBlock
            v-if="expandedProbes[res.probe] && formatProbeOutput(res)"
            :code="formatProbeOutput(res)"
            language="text"
            max-height="320px"
          />
        </div>
      </div>
    </DkSettingGroup>

    <DkSettingGroup
      icon="file-text"
      :title="t('operations.diagnostics.logsTitle')"
      :description="t('operations.diagnostics.logsDesc')"
    >
      <div class="nc-logs-controls">
        <DkSelect v-model="selectedSource" :options="sourceOptions" />
        <DkSelect v-model="selectedLines" :options="lineOptions" />
        <DkButton
          variant="tonal"
          size="sm"
          icon="refresh-cw"
          :loading="logsQuery.isFetching.value"
          @click="logsQuery.refetch()"
        >
          {{ t('operations.common.refresh') }}
        </DkButton>
      </div>

      <DkAsyncBoundary
        :loading="logsQuery.isFetching.value"
        :has-data="Boolean(logsQuery.data.value)"
        :resolved="logsQuery.isSuccess.value"
        :error="logsQuery.error.value"
        show-progress
        @retry="logsQuery.refetch()"
      >
        <DkCodeBlock v-if="logText" :code="logText" language="text" max-height="420px" />
        <DkEmptyState
          v-else
          icon="terminal"
          :title="t('operations.services.logsEmptyTitle')"
          :description="t('operations.services.logsEmptyDesc')"
        />
      </DkAsyncBoundary>
    </DkSettingGroup>
  </DkWorkPage>
</template>

<style scoped>
.nc-probe-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
}
.nc-probe-results {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 12px;
}
.nc-probe-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-row-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nc-logs-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
}
</style>
