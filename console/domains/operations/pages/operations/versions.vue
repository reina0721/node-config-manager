<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { HighSecSessionBanner, useAuth } from '~/platform/auth'
import { reportApiErrorToast, scopedQueryKey, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkConfirmDangerDialog,
  DkGrid,
  DkKeyValue,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import ReleaseNotesRenderer from '../../components/ReleaseNotesRenderer.vue'
import OperationsWorkspaceTabs from '../../components/OperationsWorkspaceTabs.vue'
import {
  checkVersionUpdate,
  fetchHealth,
  fetchLastSelfUpdateResult,
  fetchOperationJobStatus,
  fetchOperations,
  fetchVersions,
  triggerSelfUpdate,
  type JobStatusResponse,
  type ReleaseSummaryDto,
  type SelfUpdateResultDto,
  type UpdateCheckResponse,
} from '../../api/operationsApi.ts'

const { t, formatDateTime } = useConsoleI18n()
const toast = useToast()
const auth = useAuth()
const queryClient = useQueryClient()

const query = useScopedQuery({
  queryKey: ['nodectl', 'versions'],
  queryFn: fetchVersions,
})

const updateQuery = useScopedQuery({
  queryKey: ['nodectl', 'versions-check'],
  queryFn: () => checkVersionUpdate(false),
  staleTime: 10 * 60 * 1000,
  retry: false,
})

const lastResultQuery = useScopedQuery({
  queryKey: ['nodectl', 'versions-last-result'],
  queryFn: fetchLastSelfUpdateResult,
  retry: false,
})

const payload = computed(() => query.data.value?.data)
const updateReport = computed<UpdateCheckResponse | null>(() => updateQuery.data.value ?? null)
const recentReleases = computed<ReleaseSummaryDto[]>(() => updateReport.value?.recent_releases ?? [])
const selectedReleaseTag = ref<string>('')

watch(
  () => updateReport.value?.latest_tag,
  (latest) => {
    if (latest && !selectedReleaseTag.value) {
      selectedReleaseTag.value = latest
    }
  },
  { immediate: true },
)

const selectedRelease = computed<ReleaseSummaryDto | null>(() => {
  const list = recentReleases.value
  if (list.length === 0) return null
  return list.find(r => r.tag === selectedReleaseTag.value) ?? list[0] ?? null
})

const effectiveTargetTag = computed(() =>
  selectedRelease.value?.tag || updateReport.value?.latest_tag || '',
)

const effectiveReleaseNotes = computed(() =>
  selectedRelease.value?.notes ?? updateReport.value?.notes ?? '',
)

const effectiveReleaseUrl = computed(() =>
  selectedRelease.value?.url || updateReport.value?.release_url || '',
)

const canUpgradeTarget = computed(() => {
  const target = effectiveTargetTag.value
  if (!target) return false
  const current = updateReport.value?.current_version?.replace(/^v/, '')
  const targetVer = (selectedRelease.value?.version || target).replace(/^v/, '')
  if (current && targetVer === current) return false
  return Boolean(updateReport.value?.update_available || selectedRelease.value)
})

function isCurrentRelease(rel: ReleaseSummaryDto): boolean {
  const cur = updateReport.value?.current_version?.replace(/^v/, '')
  if (!cur) return false
  return rel.version.replace(/^v/, '') === cur
}

function selectRelease(tag: string) {
  selectedReleaseTag.value = tag
}
const lastUpdateResult = computed<SelfUpdateResultDto | null>(() =>
  lastResultQuery.data.value?.has_result ? (lastResultQuery.data.value.result ?? null) : null,
)

const lastResultTone = computed<'success' | 'warning' | 'danger' | 'info'>(() => {
  const outcome = lastUpdateResult.value?.outcome
  if (outcome === 'succeeded') return 'success'
  if (outcome === 'rolled_back') return 'warning'
  if (outcome === 'in_progress') return 'info'
  return 'danger'
})

const lastResultLabel = computed(() => {
  const outcome = lastUpdateResult.value?.outcome
  if (outcome === 'succeeded') return t('operations.versions.lastResultSucceeded')
  if (outcome === 'rolled_back') return t('operations.versions.lastResultRolledBack')
  if (outcome === 'in_progress') return t('operations.versions.lastResultInProgress')
  return t('operations.versions.lastResultFailed')
})

const componentsList = computed(() =>
  Object.entries(payload.value?.components ?? {}).map(([name, version]) => ({ name, version })),
)

const checkingForce = ref(false)
const confirmOpen = ref(false)
const upgrading = ref(false)
const activeJob = ref<JobStatusResponse | null>(null)
const restartingInto = ref<string | null>(null)
const isRestarting = computed(() => restartingInto.value !== null)
const restartTimedOut = ref(false)

let pollTimer: ReturnType<typeof setTimeout> | null = null
let reconnectTimer: ReturnType<typeof setTimeout> | null = null
let unmounted = false

function clearTimers() {
  if (pollTimer) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
  if (reconnectTimer) {
    clearTimeout(reconnectTimer)
    reconnectTimer = null
  }
}

onBeforeUnmount(() => {
  unmounted = true
  clearTimers()
})

const STEP_LABELS: Record<string, string> = {
  preflight: 'operations.versions.stepPreflight',
  ensure_cosign: 'operations.versions.stepEnsureCosign',
  verify_signature: 'operations.versions.stepVerifySignature',
  download_archive: 'operations.versions.stepDownloadArchive',
  verify_binary: 'operations.versions.stepVerifyBinary',
  stage_and_publish: 'operations.versions.stepStagePublish',
  schedule_restart: 'operations.versions.stepScheduleRestart',
}

function stepLabel(id: string): string {
  const key = STEP_LABELS[id]
  return key ? t(key) : id
}

function stepStatusLabel(status: string): string {
  switch (status) {
    case 'done':
      return t('operations.jobs.stepDone')
    case 'failed':
      return t('operations.jobs.stepFailed')
    case 'running':
      return t('operations.jobs.stepRunning')
    case 'skipped':
      return t('operations.jobs.stepSkipped')
    default:
      return t('operations.jobs.stepPending')
  }
}

function stepTone(status: string): 'success' | 'danger' | 'info' | 'neutral' | 'warning' {
  if (status === 'done') return 'success'
  if (status === 'failed') return 'danger'
  if (status === 'running') return 'info'
  if (status === 'skipped') return 'neutral'
  return 'warning'
}

function startReconnectWatcher(targetVersion?: string) {
  restartingInto.value = targetVersion ?? ''
  restartTimedOut.value = false
  const cleanTarget = targetVersion ? targetVersion.replace(/^v/, '') : null
  const initialVersion = payload.value?.nodectl ?? updateReport.value?.current_version ?? null
  let attempts = 0
  const maxAttempts = 30

  const probe = async () => {
    if (unmounted) return
    attempts += 1
    try {
      const health = await fetchHealth()
      const matched = Boolean(
        health.ok
        && health.version
        && (cleanTarget
          ? health.version === cleanTarget
          : !initialVersion || health.version !== initialVersion || attempts >= 3),
      )
      if (matched) {
        restartingInto.value = null
        toast.success(t('operations.versions.upgradeCompleteToast', { version: `v${health.version}` }))
        await auth.hydrateSession()
        await Promise.all([
          query.refetch(),
          queryClient.invalidateQueries({ queryKey: ['nodectl', 'versions-check'] }),
          queryClient.invalidateQueries({ queryKey: ['nodectl', 'versions-last-result'] }),
        ])
        return
      }
    } catch {
      // Expected transient 502 / connection reset while nodectl-admin restarts.
    }
    if (attempts >= maxAttempts) {
      restartingInto.value = null
      restartTimedOut.value = true
      return
    }
    reconnectTimer = setTimeout(probe, 1500)
  }

  reconnectTimer = setTimeout(probe, 2500)
}

function scheduleJobPoll(jobId: string, expectedTarget?: string) {
  clearTimers()
  let consecutiveErrors = 0
  const maxConsecutiveErrors = 10

  const poll = async () => {
    if (unmounted) return
    try {
      const snap = await fetchOperationJobStatus(jobId)
      consecutiveErrors = 0
      activeJob.value = snap
      if (snap.finished !== null && snap.finished !== undefined) {
        void queryClient.invalidateQueries({ queryKey: ['nodectl', 'versions-last-result'] })
        if (snap.ok) {
          const resultObj = (snap.result ?? {}) as Record<string, unknown>
          const targetTag =
            typeof resultObj.target_tag === 'string'
              ? resultObj.target_tag
              : expectedTarget || updateReport.value?.latest_tag || ''
          if (resultObj.restart_scheduled) {
            startReconnectWatcher(targetTag || undefined)
          } else {
            await query.refetch()
            await queryClient.invalidateQueries({ queryKey: ['nodectl', 'versions-check'] })
          }
        }
        return
      }
      pollTimer = setTimeout(poll, 1200)
    } catch {
      // If the daemon already restarted mid-poll after staging, switch to reconnect watcher.
      const staged = activeJob.value?.steps?.some(
        s => s.id === 'stage_and_publish' && (s.status === 'done' || s.status === 'running'),
      )
      const target = expectedTarget || updateReport.value?.latest_tag
      if (staged) {
        startReconnectWatcher(target || undefined)
        return
      }
      consecutiveErrors += 1
      if (consecutiveErrors >= maxConsecutiveErrors) {
        toast.warning(t('operations.versions.pollErrorLimitToast'))
        return
      }
      pollTimer = setTimeout(poll, 1800)
    }
  }
  pollTimer = setTimeout(poll, 800)
}

onMounted(async () => {
  try {
    const ops = await fetchOperations()
    const running = ops.data.jobs.find(j => j.kind === 'self_update' && j.finished == null)
    if (running) {
      activeJob.value = running
      scheduleJobPoll(running.id)
    }
  } catch {
    // Silent hydration failure on initial mount.
  }
})

async function onForceCheck() {
  checkingForce.value = true
  try {
    const fresh = await checkVersionUpdate(true)
    queryClient.setQueryData(scopedQueryKey(['nodectl', 'versions-check']), fresh)
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    checkingForce.value = false
  }
}

async function onConfirmUpgrade() {
  const target = effectiveTargetTag.value
  if (!target) return
  upgrading.value = true
  try {
    const res = await triggerSelfUpdate({ target_version: target })
    confirmOpen.value = false
    toast.success(t('operations.versions.upgradeStartedToast', { id: res.job }))
    const snap = await fetchOperationJobStatus(res.job)
    activeJob.value = snap
    scheduleJobPoll(res.job, target)
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    upgrading.value = false
  }
}

const jobBadgeTone = computed<'info' | 'success' | 'danger'>(() => {
  if (!activeJob.value || activeJob.value.finished == null) return 'info'
  return activeJob.value.ok ? 'success' : 'danger'
})

const jobBadgeText = computed(() => {
  if (!activeJob.value || activeJob.value.finished == null) return t('operations.versions.progressRunning')
  return activeJob.value.ok ? t('operations.versions.progressDone') : t('operations.versions.progressFailed')
})
</script>

<template>
  <DkWorkPage :title="t('operations.versions.title')" :description="t('operations.versions.description')">
    <template #actions>
      <DkButton
        variant="tonal"
        icon="search"
        :loading="checkingForce || updateQuery.isFetching.value"
        @click="onForceCheck"
      >
        {{ t('operations.versions.checkNowAction') }}
      </DkButton>
      <DkButton
        v-if="canUpgradeTarget"
        variant="filled"
        icon="download"
        :loading="upgrading"
        :disabled="isRestarting || Boolean(activeJob && activeJob.finished == null)"
        @click="confirmOpen = true"
      >
        {{ t('operations.versions.upgradeNowAction', { version: effectiveTargetTag }) }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>

    <OperationsWorkspaceTabs active="versions" />

    <HighSecSessionBanner />

    <DkBanner
      v-if="isRestarting"
      tone="info"
      :title="restartingInto ? t('operations.versions.restartingNotice', { version: restartingInto }) : t('operations.versions.restartingNoticeGeneric')"
    />
    <DkBanner
      v-else-if="restartTimedOut"
      tone="warning"
      :title="t('operations.versions.restartTimeoutNotice')"
    />

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      skeleton-variant="detail"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup
        icon="download"
        :title="t('operations.versions.onlineUpdateTitle')"
        :description="t('operations.versions.onlineUpdateDesc')"
      >
        <template #badge>
          <DkBadge v-if="updateQuery.isFetching.value && !updateReport" tone="neutral" size="sm">
            {{ t('operations.versions.checkingBadge') }}
          </DkBadge>
          <DkBadge v-else-if="updateReport?.update_available" tone="primary" size="sm">
            {{ t('operations.versions.updateAvailableBadge', { version: updateReport.latest_tag }) }}
          </DkBadge>
          <DkBadge v-else-if="updateReport" tone="success" size="sm">
            {{ t('operations.versions.upToDateBadge') }}
          </DkBadge>
        </template>

        <DkBanner
          v-if="updateQuery.isError.value && !updateReport"
          tone="warning"
          :title="t('operations.versions.checkFailedNotice')"
        />

        <DkKeyValue
          v-else-if="updateReport"
          :columns="2"
          :items="[
            { key: 'cur', label: t('operations.versions.currentVersionLabel'), value: `v${updateReport.current_version}`, mono: true },
            { key: 'latest', label: t('operations.versions.latestVersionLabel'), value: updateReport.latest_tag, mono: true },
            {
              key: 'pub',
              label: t('operations.versions.publishedAtLabel'),
              value: updateReport.published_at ? formatDateTime(updateReport.published_at) : '—',
              tabular: true,
            },
            {
              key: 'src',
              label: t('operations.versions.sourceLabel'),
              value:
                updateReport.source === 'github_api'
                  ? t('operations.versions.sourceApi')
                  : t('operations.versions.sourceRedirect'),
            },
          ]"
        />

        <div v-if="recentReleases.length > 0" class="nc-recent-releases">
          <div class="nc-release-notes__head">
            <span>{{ t('operations.versions.recentReleasesTitle') }}</span>
            <span class="nc-recent-releases__desc">{{ t('operations.versions.recentReleasesDesc') }}</span>
          </div>
          <div class="nc-step-list">
            <DkTonalRow
              v-for="rel in recentReleases"
              :key="rel.tag"
              :label="rel.tag"
              :description="rel.published_at ? formatDateTime(rel.published_at) : '—'"
              :interactive="true"
              @click="selectRelease(rel.tag)"
            >
              <div class="nc-release-row-actions">
                <DkBadge v-if="isCurrentRelease(rel)" tone="neutral" size="sm">
                  {{ t('operations.versions.currentReleaseBadge') }}
                </DkBadge>
                <DkBadge v-if="rel.tag === updateReport?.latest_tag" tone="success" size="sm">
                  {{ t('operations.versions.latestReleaseBadge') }}
                </DkBadge>
                <DkBadge v-if="effectiveTargetTag === rel.tag" tone="primary" size="sm">
                  {{ t('operations.versions.selectedReleaseBadge') }}
                </DkBadge>
                <DkButton
                  v-else
                  variant="text"
                  size="sm"
                  @click.stop="selectRelease(rel.tag)"
                >
                  {{ t('operations.versions.selectReleaseAction') }}
                </DkButton>
              </div>
            </DkTonalRow>
          </div>
        </div>

        <div v-if="effectiveReleaseNotes" class="nc-release-notes">
          <div class="nc-release-notes__head">
            <span>{{ t('operations.versions.releaseNotesTitle') }} · {{ effectiveTargetTag }}</span>
            <a
              v-if="effectiveReleaseUrl"
              :href="effectiveReleaseUrl"
              target="_blank"
              rel="noopener noreferrer"
              class="nc-release-notes__link"
            >
              {{ t('operations.versions.viewReleaseLink') }} <span aria-hidden="true">↗</span>
            </a>
          </div>
          <ReleaseNotesRenderer :source="effectiveReleaseNotes" />
        </div>
      </DkSettingGroup>

      <DkSettingGroup
        v-if="lastUpdateResult"
        icon="history"
        :title="t('operations.versions.lastResultTitle')"
      >
        <template #badge>
          <DkBadge :tone="lastResultTone" size="sm">{{ lastResultLabel }}</DkBadge>
        </template>
        <DkKeyValue
          :columns="2"
          :items="[
            {
              key: 'transition',
              label: t('operations.versions.lastResultTransition'),
              value: `v${lastUpdateResult.from_version} -> ${lastUpdateResult.target_tag}`,
              mono: true,
            },
            {
              key: 'doctor',
              label: t('operations.versions.lastResultDoctor'),
              value: lastUpdateResult.doctor_ok ? t('operations.common.yes') : t('operations.common.no'),
            },
            {
              key: 'finished',
              label: t('operations.versions.lastResultFinishedAt'),
              value: lastUpdateResult.finished_at ? formatDateTime(lastUpdateResult.finished_at * 1000) : '—',
              tabular: true,
            },
            {
              key: 'reason',
              label: t('operations.versions.lastResultReason'),
              value: lastUpdateResult.reason || '—',
            },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        v-if="activeJob"
        icon="activity"
        :title="t('operations.versions.progressTitle')"
        :description="activeJob.id"
      >
        <template #badge>
          <DkBadge :tone="jobBadgeTone" size="sm">{{ jobBadgeText }}</DkBadge>
        </template>

        <DkBanner
          v-if="activeJob.finished != null && activeJob.ok === false && activeJob.message"
          tone="danger"
          :title="activeJob.message"
        />

        <div class="nc-step-list">
          <DkTonalRow
            v-for="step in activeJob.steps ?? []"
            :key="step.id"
            :label="stepLabel(step.id)"
            :description="step.detail || '—'"
          >
            <DkBadge :tone="stepTone(step.status)" size="sm">
              {{ stepStatusLabel(step.status) }}
            </DkBadge>
          </DkTonalRow>
        </div>
      </DkSettingGroup>

      <DkSettingGroup icon="package" :title="t('operations.versions.pointerTitle')">
        <DkKeyValue
          :columns="3"
          :items="[
            { key: 'nodectl', label: t('operations.versions.nodectlLabel'), value: payload?.nodectl ? `v${payload.nodectl}` : '—', mono: true },
            { key: 'current', label: t('operations.versions.currentReleaseLabel'), value: payload?.current_release || t('operations.common.none'), mono: true },
            { key: 'previous', label: t('operations.versions.previousReleaseLabel'), value: payload?.previous_release || t('operations.common.none'), mono: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        icon="cpu"
        :title="t('operations.versions.componentsTitle')"
        :description="t('operations.versions.componentsDesc')"
      >
        <DkGrid :cols="2" gap="sm">
          <DkTonalRow
            v-for="item in componentsList"
            :key="item.name"
            :label="item.name"
            :description="t('operations.versions.pinnedDesc')"
          >
            <DkBadge tone="primary" size="sm" class="dk-tabular">{{ item.version }}</DkBadge>
          </DkTonalRow>
        </DkGrid>
      </DkSettingGroup>
    </DkAsyncBoundary>

    <DkConfirmDangerDialog
      :open="confirmOpen"
      :title="t('operations.versions.confirmTitle', { version: effectiveTargetTag })"
      :description="t('operations.versions.confirmDesc')"
      :confirm-keyword="effectiveTargetTag || 'upgrade'"
      :require-reason="false"
      :confirm-label="t('operations.versions.confirmAction')"
      :cancel-label="t('operations.common.cancel')"
      :loading="upgrading"
      @update:open="v => { confirmOpen = v }"
      @confirm="onConfirmUpgrade"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-release-notes {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-release-notes__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  font-size: var(--dk-text-xs);
  font-weight: 600;
  color: var(--md-sys-color-on-surface-variant);
}

.nc-release-notes__link {
  color: var(--md-sys-color-primary);
  text-decoration: none;
  font-weight: 500;
}

.nc-release-notes__link:hover {
  text-decoration: underline;
}

.nc-release-notes__link:focus-visible {
  outline: 2px solid var(--md-sys-color-primary);
  outline-offset: 2px;
  border-radius: var(--dk-radius-xs, 4px);
}

.nc-recent-releases {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.nc-recent-releases__desc {
  font-weight: 400;
  color: var(--md-sys-color-on-surface-variant);
}

.nc-release-row-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.nc-step-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
</style>
