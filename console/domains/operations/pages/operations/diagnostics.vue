<script setup lang="ts">
import { HighSecSessionBanner } from '~/platform/auth'
import { reportApiErrorToast, useRouteQueryState, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkCodeBlock,
  DkConfirmDangerDialog,
  DkCopyable,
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
  fetchDiagnosticsBundle,
  runDiagnosticProbe,
  runSafeDiagnosticAction,
  triggerRecovery,
  type DiagnosticProbeKind,
  type DiagnosticProbeResult,
  type DiagnosticSuiteReport,
  type SafeAdminAction,
  type SafeAdminActionResult,
} from '../../api/operationsApi.ts'
import OperationsWorkspaceTabs from '../../components/OperationsWorkspaceTabs.vue'

const { t, formatDateTime } = useConsoleI18n()
const toast = useToast()

const selectedSource = useRouteQueryState<string>('source', 'journal:nodectl-admin')
const selectedLines = useRouteQueryState<string>('lines', '150', {
  allowed: ['100', '150', '300', '500'],
})
const runningProbe = ref<DiagnosticProbeKind | null>(null)
const runningAction = ref<SafeAdminAction | null>(null)
const exportingBundle = ref(false)
const lastSuite = ref<DiagnosticSuiteReport | null>(null)
const lastActionResult = ref<SafeAdminActionResult | null>(null)
const expandedProbes = ref<Record<string, boolean>>({})

const logsQuery = useScopedQuery({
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

const PROBE_LABEL_MAP = new Map<string, string>(PROBES.map(p => [p.kind, p.labelKey]))

function probeTitle(probe: string): string {
  const key = PROBE_LABEL_MAP.get(probe)
  return key ? t(key) : probe
}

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

const SAFE_ACTIONS: readonly { action: SafeAdminAction; labelKey: string }[] = [
  { action: 'nginx_test_and_reload', labelKey: 'operations.diagnostics.actionNginxReload' },
  { action: 'xray_config_test', labelKey: 'operations.diagnostics.actionXrayTest' },
  { action: 'dump_nft_rules', labelKey: 'operations.diagnostics.actionDumpNft' },
  { action: 'inspect_warp_routing', labelKey: 'operations.diagnostics.actionInspectWarp' },
  { action: 'verify_acme_cert', labelKey: 'operations.diagnostics.actionVerifyAcme' },
  { action: 'flush_share_cache', labelKey: 'operations.diagnostics.actionFlushShare' },
]

const ACTION_LABEL_MAP = new Map<string, string>(SAFE_ACTIONS.map(a => [a.action, a.labelKey]))

function actionTitle(action: string): string {
  const key = ACTION_LABEL_MAP.get(action)
  return key ? t(key) : action
}

async function onRunSafeAction(action: SafeAdminAction) {
  runningAction.value = action
  try {
    const res = await runSafeDiagnosticAction(action)
    lastActionResult.value = res
    if (res.ok) {
      toast.success(t('operations.diagnostics.actionSuccessToast'))
    } else {
      toast.warning(t('operations.diagnostics.actionFailedToast'))
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    runningAction.value = null
  }
}

async function onDownloadBundle() {
  exportingBundle.value = true
  try {
    const bundle = await fetchDiagnosticsBundle()
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `nodectl-diagnostics-v${bundle.version}-${bundle.generated_at}.json`
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
    toast.success(t('operations.diagnostics.bundleExportedToast'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    exportingBundle.value = false
  }
}

const RESCUE_INIT_CMD = 'sudo nodectl rescue-init --ttl-hours 72 --listen 127.0.0.1:9089'
const RESCUE_DISABLE_CMD = 'sudo nodectl rescue-disable'

const recoveryDialogOpen = ref(false)
const recovering = ref(false)

async function onConfirmRecovery() {
  recovering.value = true
  try {
    await triggerRecovery()
    recoveryDialogOpen.value = false
    toast.success(t('operations.diagnostics.recoverySuccessToast'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    recovering.value = false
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
        icon="download"
        :loading="exportingBundle"
        @click="onDownloadBundle"
      >
        {{ t('operations.diagnostics.downloadBundleAction') }}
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

    <OperationsWorkspaceTabs active="diagnostics" />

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
            class="dk-tabular"
            :label="probeTitle(res.probe)"
            :description="t('operations.diagnostics.runMeta', { summary: res.summary, duration: res.duration_ms, code: res.exit_code })"
          >
            <div class="nc-row-actions">
              <DkBadge :tone="res.ok ? 'success' : 'danger'" size="sm">
                {{ res.ok ? t('operations.diagnostics.passBadge') : t('operations.diagnostics.failBadge') }}
              </DkBadge>
              <DkButton
                v-if="formatProbeOutput(res)"
                variant="text"
                size="sm"
                :aria-expanded="Boolean(expandedProbes[res.probe])"
                @click="toggleExpanded(res.probe)"
              >
                {{ expandedProbes[res.probe] ? t('operations.diagnostics.hideOutput') : t('operations.diagnostics.showOutput') }}
              </DkButton>
            </div>
          </DkTonalRow>
          <DkCodeBlock
            v-if="expandedProbes[res.probe] && formatProbeOutput(res)"
            :code="formatProbeOutput(res)"
            :copy-label="t('operations.common.copy')"
            max-height="320px"
          />
        </div>
      </div>
    </DkSettingGroup>

    <DkSettingGroup
      icon="shield"
      :title="t('operations.diagnostics.actionsTitle')"
      :description="t('operations.diagnostics.actionsDesc')"
    >
      <div class="nc-probe-grid">
        <DkButton
          v-for="item in SAFE_ACTIONS"
          :key="item.action"
          variant="tonal"
          size="sm"
          :loading="runningAction === item.action"
          :disabled="Boolean(runningAction)"
          @click="onRunSafeAction(item.action)"
        >
          {{ t(item.labelKey) }}
        </DkButton>
      </div>
      <div v-if="lastActionResult" class="nc-probe-card">
        <DkTonalRow
          class="dk-tabular"
          :label="actionTitle(lastActionResult.action)"
          :description="t('operations.diagnostics.runMeta', { summary: lastActionResult.summary, duration: lastActionResult.duration_ms, code: lastActionResult.exit_code })"
        >
          <DkBadge :tone="lastActionResult.ok ? 'success' : 'danger'" size="sm">
            {{ lastActionResult.ok ? t('operations.diagnostics.passBadge') : t('operations.diagnostics.failBadge') }}
          </DkBadge>
        </DkTonalRow>
        <DkCodeBlock
          v-if="lastActionResult.stdout || lastActionResult.stderr"
          :code="[lastActionResult.stdout, lastActionResult.stderr].filter(Boolean).join('\n--- stderr ---\n')"
          :copy-label="t('operations.common.copy')"
          max-height="260px"
        />
      </div>
    </DkSettingGroup>

    <DkSettingGroup
      icon="shield-alert"
      :title="t('operations.diagnostics.rescueTitle')"
      :description="t('operations.diagnostics.rescueDesc')"
    >
      <template #actions>
        <DkButton
          variant="tonal"
          size="sm"
          icon="rotate-ccw"
          :loading="recovering"
          @click="recoveryDialogOpen = true"
        >
          {{ t('operations.diagnostics.triggerRecoveryAction') }}
        </DkButton>
      </template>

      <div class="nc-rescue-commands">
        <DkTonalRow
          :label="t('operations.diagnostics.rescueInitLabel')"
          :description="t('operations.diagnostics.rescueInitDesc')"
        >
          <DkCopyable :value="RESCUE_INIT_CMD" mono />
        </DkTonalRow>
        <DkTonalRow
          :label="t('operations.diagnostics.rescueDisableLabel')"
          :description="t('operations.diagnostics.rescueDisableDesc')"
        >
          <DkCopyable :value="RESCUE_DISABLE_CMD" mono />
        </DkTonalRow>
      </div>
    </DkSettingGroup>

    <DkSettingGroup
      icon="file-text"
      :title="t('operations.diagnostics.logsTitle')"
      :description="t('operations.diagnostics.logsDesc')"
    >
      <div class="nc-logs-controls">
        <DkSelect
          v-model="selectedSource"
          :options="sourceOptions"
          :aria-label="t('operations.diagnostics.logSourceLabel')"
        />
        <DkSelect
          v-model="selectedLines"
          :options="lineOptions"
          :aria-label="t('operations.diagnostics.logLinesLabel')"
        />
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
        <DkCodeBlock
          v-if="logText"
          :code="logText"
          :copy-label="t('operations.common.copy')"
          max-height="420px"
        />
        <DkEmptyState
          v-else
          icon="terminal"
          :title="t('operations.diagnostics.logsEmptyTitle')"
          :description="t('operations.diagnostics.logsEmptyDesc')"
        />
      </DkAsyncBoundary>
    </DkSettingGroup>

    <DkConfirmDangerDialog
      :open="recoveryDialogOpen"
      :title="t('operations.diagnostics.recoveryDialogTitle')"
      :description="t('operations.diagnostics.recoveryDialogDesc')"
      confirm-keyword="recover"
      :require-reason="false"
      :confirm-label="t('operations.diagnostics.triggerRecoveryAction')"
      :cancel-label="t('operations.common.cancel')"
      :loading="recovering"
      @update:open="v => { recoveryDialogOpen = v }"
      @confirm="onConfirmRecovery"
    />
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
.nc-rescue-commands {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
</style>
