<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { isApiError } from '~/sdk'
import { reportApiErrorToast, useJobTracker, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkCopyable,
  DkElevatedCard,
  DkField,
  DkGrid,
  DkKeyValue,
  DkSettingGroup,
  DkSettingRow,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  fetchDns,
  fetchDnsJob,
  fetchRecentDnsJobs,
  startDnsProvision,
  updateDns,
  verifyDnsToken,
  type DnsVerifyResponse,
  type JobStatusResponse,
} from '../../api/trafficApi.ts'

const { t, tError, formatDateTime } = useConsoleI18n()
const router = useRouter()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const query = useScopedQuery({
  queryKey: ['nodectl', 'dns'],
  queryFn: fetchDns,
})

const payload = computed(() => query.data.value?.data)

const REDACTED_SENTINEL = '[REDACTED]'

const cloudflareToken = ref('')
const acmeEmail = ref('')

function onTokenInput(val: string) {
  cloudflareToken.value = val.trim() === REDACTED_SENTINEL ? '' : val
}

function sanitizeTokenInput(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed || trimmed === REDACTED_SENTINEL) return null
  return trimmed
}

const cfTokenPlaceholder = computed(() =>
  payload.value?.cloudflare_token_configured
    ? t('traffic.dns.cfTokenSavedPlaceholder')
    : t('traffic.dns.cfTokenPlaceholder'),
)
const busy = ref(false)
const verifying = ref(false)
const activeJob = ref<JobStatusResponse | null>(null)
const cutoverTransition = ref(false)
const lastError = ref<{ title: string; detail?: string } | null>(null)
const verifyResult = ref<DnsVerifyResponse | null>(null)
let pollTimer: ReturnType<typeof setTimeout> | null = null

function stopPolling() {
  if (pollTimer !== null) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
}

onBeforeUnmount(() => stopPolling())

onMounted(async () => {
  try {
    const ops = await fetchRecentDnsJobs()
    const latest = ops?.data?.jobs?.find(j => j.kind === 'dns_tls_provision')
    if (latest && (latest.finished === null || latest.finished === undefined)) {
      activeJob.value = latest
      busy.value = true
      void pollProvisionJob(latest.id)
    }
  } catch {
    // best-effort hydration on mount
  }
})

function recordError(err: unknown) {
  if (isApiError(err)) {
    const title = tError(err.code, err.message)
    const detail = err.message && err.message !== err.code && err.message !== title ? err.message : undefined
    lastError.value = { title, detail }
  } else {
    lastError.value = {
      title: err instanceof Error ? err.message : t('traffic.dns.requestFailed'),
    }
  }
  reportApiErrorToast(err)
}

async function onVerifyToken() {
  verifying.value = true
  lastError.value = null
  verifyResult.value = null
  try {
    const res = await verifyDnsToken({
      cloudflare_token: sanitizeTokenInput(cloudflareToken.value),
    })
    verifyResult.value = res
    if (res.valid) {
      toast.success(t('traffic.dns.verifySuccess'))
    } else {
      toast.warning(t('traffic.dns.verifyInvalid'), res.detail ?? undefined)
    }
  } catch (err) {
    recordError(err)
  } finally {
    verifying.value = false
  }
}

async function onSaveCredentials() {
  busy.value = true
  lastError.value = null
  try {
    await updateDns({
      cloudflare_token: sanitizeTokenInput(cloudflareToken.value),
      acme_email: acmeEmail.value.trim() || null,
      provision: false,
    })
    cloudflareToken.value = ''
    toast.success(t('traffic.dns.credentialsSaved'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'dns'] })
  } catch (err) {
    recordError(err)
  } finally {
    busy.value = false
  }
}

async function pollProvisionJob(jobId: string) {
  stopPolling()
  try {
    const status = await fetchDnsJob(jobId)
    activeJob.value = status
    if (status.finished === null || status.finished === undefined) {
      pollTimer = setTimeout(() => void pollProvisionJob(jobId), 1500)
      return
    }
    busy.value = false
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'dns'] })
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] })
    if (status.ok) {
      const result = status.result as { cutover_scheduled?: boolean } | null | undefined
      cutoverTransition.value = Boolean(result?.cutover_scheduled)
      toast.success(t('traffic.dns.provisionSuccess'))
    } else {
      lastError.value = {
        title: tError(status.error || 'runtime_failed', status.message || undefined),
        detail: status.message ?? undefined,
      }
      toast.error(lastError.value.title, lastError.value.detail)
    }
  } catch (err) {
    const certVerified = activeJob.value?.steps?.some(
      s => s.id === 'verify_cert' && s.status === 'done',
    )
    if (certVerified && domainConsoleUrl.value) {
      busy.value = false
      cutoverTransition.value = true
      toast.success(t('traffic.dns.cutoverTitle'))
      return
    }
    busy.value = false
    recordError(err)
  }
}

async function onStartProvision() {
  busy.value = true
  cutoverTransition.value = false
  lastError.value = null
  activeJob.value = null
  try {
    const task = await startDnsProvision({
      cloudflare_token: sanitizeTokenInput(cloudflareToken.value),
      acme_email: acmeEmail.value.trim() || null,
    })
    cloudflareToken.value = ''
    void jobTracker.pollJob(task.job)
    await pollProvisionJob(task.job)
  } catch (err) {
    busy.value = false
    recordError(err)
  }
}

function stepLabel(stepId: string): string {
  return t(`traffic.dns.step.${stepId}`)
}

function stepStatusLabel(status: string): string {
  switch (status) {
    case 'done':
      return t('traffic.dns.stepStatus.done')
    case 'failed':
      return t('traffic.dns.stepStatus.failed')
    case 'running':
      return t('traffic.dns.stepStatus.running')
    case 'skipped':
      return t('traffic.dns.stepStatus.skipped')
    default:
      return t('traffic.dns.stepStatus.pending')
  }
}

function stepTone(status: string): 'success' | 'danger' | 'info' | 'neutral' | 'warning' {
  if (status === 'done') return 'success'
  if (status === 'failed') return 'danger'
  if (status === 'running') return 'info'
  if (status === 'skipped') return 'neutral'
  return 'warning'
}

const domainConsoleUrl = computed(() => {
  const result = activeJob.value?.result as { console_url?: string } | null | undefined
  if (result?.console_url) return result.console_url
  return payload.value?.domain ? `https://${payload.value.domain}/nc/` : null
})
function openDomainConsole() {
  if (domainConsoleUrl.value) {
    window.open(domainConsoleUrl.value, '_blank', 'noopener')
  }
}
</script>

<template>
  <DkWorkPage :title="t('traffic.dns.title')" :description="t('traffic.dns.description')">
    <template #actions>
      <DkButton variant="tonal" size="sm" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('traffic.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isPending.value || query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      skeleton-variant="detail"
      show-progress
      @retry="query.refetch()"
    >
      <DkBanner
        v-if="lastError"
        tone="danger"
        :title="lastError.title"
        :description="lastError.detail"
      />

      <DkBanner
        v-if="cutoverTransition && domainConsoleUrl"
        tone="success"
        :title="t('traffic.dns.cutoverTitle')"
        :description="t('traffic.dns.cutoverDesc', { url: domainConsoleUrl })"
      >
        <template #actions>
          <DkButton variant="filled" size="sm" icon="external-link" @click="openDomainConsole">
            {{ t('traffic.dns.openDomainConsole') }}
          </DkButton>
        </template>
      </DkBanner>

      <DkSettingGroup
        v-if="activeJob"
        icon="activity"
        :title="t('traffic.dns.jobTitle')"
        :description="activeJob.id.slice(0, 16)"
      >
        <template #badge>
          <DkBadge
            :tone="activeJob.ok === true ? 'success' : activeJob.ok === false ? 'danger' : 'info'"
            size="sm"
          >
            {{ activeJob.ok === true ? t('traffic.dns.jobDone') : activeJob.ok === false ? t('traffic.dns.jobFailed') : t('traffic.dns.jobRunning') }}
          </DkBadge>
        </template>
        <template v-if="activeJob.ok && domainConsoleUrl" #actions>
          <DkButton
            variant="filled"
            size="sm"
            icon="external-link"
            @click="openDomainConsole"
          >
            {{ t('traffic.dns.openDomainConsole') }}
          </DkButton>
        </template>
        <div class="nc-status-rows">
          <DkTonalRow
            v-for="step in activeJob.steps"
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

      <DkSettingGroup
        icon="globe"
        :title="t('traffic.dns.statusTitle')"
        :description="t('traffic.dns.statusDesc')"
      >
        <DkKeyValue
          :columns="2"
          :items="[
            { key: 'domain', label: t('traffic.dns.primaryDomain'), value: payload?.domain || '—', mono: true },
            { key: 'reality', label: t('traffic.dns.realityDomain'), value: payload?.reality_domain || '—', mono: true },
          ]"
        >
          <template v-if="payload?.domain" #value-domain>
            <DkCopyable :value="payload.domain" mono />
          </template>
          <template v-if="payload?.reality_domain" #value-reality>
            <DkCopyable :value="payload.reality_domain" mono />
          </template>
        </DkKeyValue>
        <div class="nc-status-rows">
          <DkTonalRow
            :label="t('traffic.dns.cfTokenLabel')"
            :description="t('traffic.dns.cfTokenStoredDesc')"
          >
            <DkBadge :tone="payload?.cloudflare_token_configured ? 'success' : 'warning'" size="sm">
              {{ payload?.cloudflare_token_configured ? t('traffic.dns.configured') : t('traffic.dns.notConfigured') }}
            </DkBadge>
          </DkTonalRow>
          <DkTonalRow
            :label="t('traffic.dns.acmeEmailLabel')"
            :description="t('traffic.dns.acmeEmailStoredDesc')"
          >
            <DkBadge :tone="payload?.acme_email_configured ? 'success' : 'neutral'" size="sm">
              {{ payload?.acme_email_configured ? t('traffic.dns.configured') : t('traffic.dns.notConfigured') }}
            </DkBadge>
          </DkTonalRow>
          <DkTonalRow
            :label="t('traffic.dns.tlsCertLabel')"
            :description="t('traffic.dns.tlsCertDesc')"
          >
            <DkBadge :tone="payload?.tls_cert_present ? 'success' : 'warning'" size="sm">
              {{ payload?.tls_cert_present ? t('traffic.dns.certReady') : t('traffic.dns.certPending') }}
            </DkBadge>
          </DkTonalRow>
        </div>
      </DkSettingGroup>

      <DkSettingGroup
        v-if="payload?.cert_info"
        icon="shield-check"
        :title="t('traffic.dns.certInfoTitle')"
        :description="payload.cert_info.issuer"
      >
        <DkKeyValue
          :columns="2"
          :items="[
            { key: 'subject', label: t('traffic.dns.certSubject'), value: payload.cert_info.subject || '—', mono: true },
            { key: 'notBefore', label: t('traffic.dns.certNotBefore'), value: payload.cert_info.not_before || '—', mono: true },
            { key: 'notAfter', label: t('traffic.dns.certNotAfter'), value: payload.cert_info.not_after || '—', mono: true },
            { key: 'sans', label: 'SANs', value: payload.cert_info.sans?.join(', ') || '—', mono: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        v-if="payload?.preflight?.length"
        icon="cpu"
        :title="t('traffic.dns.preflightTitle')"
        :description="t('traffic.dns.preflightDesc')"
      >
        <div class="nc-preflight-strip">
          <DkBadge
            v-for="item in payload.preflight"
            :key="item.name"
            :tone="item.ok ? 'success' : 'warning'"
            size="sm"
          >
            {{ item.name }}: {{ item.ok ? 'OK' : (item.detail || 'missing') }}
          </DkBadge>
        </div>
      </DkSettingGroup>

      <DkSettingGroup
        icon="key"
        :title="t('traffic.dns.provisionTitle')"
        :description="t('traffic.dns.provisionDesc')"
      >
        <DkSettingRow
          :title="t('traffic.dns.cfTokenLabel')"
          :description="t('traffic.dns.cfTokenInputDesc')"
        >
          <div class="nc-token-input-row">
            <DkBadge :tone="payload?.cloudflare_token_configured ? 'success' : 'neutral'" size="sm">
              {{ payload?.cloudflare_token_configured ? t('traffic.dns.cfTokenConfiguredBadge') : t('traffic.dns.cfTokenNotConfiguredBadge') }}
            </DkBadge>
            <DkField
              :model-value="cloudflareToken"
              type="password"
              :placeholder="cfTokenPlaceholder"
              autocomplete="new-password"
              @update:model-value="onTokenInput"
            />
          </div>
        </DkSettingRow>
        <DkSettingRow
          :title="t('traffic.dns.acmeEmailInputLabel')"
          :description="t('traffic.dns.acmeEmailInputDesc')"
        >
          <DkField
            v-model="acmeEmail"
            :placeholder="t('traffic.dns.acmeEmailPlaceholder')"
            autocomplete="off"
          />
        </DkSettingRow>
        <div class="nc-actions">
          <DkButton
            variant="tonal"
            icon="check-circle"
            :loading="verifying"
            :disabled="busy || (!cloudflareToken.trim() && !payload?.cloudflare_token_configured)"
            @click="onVerifyToken"
          >
            {{ t('traffic.dns.verifyAction') }}
          </DkButton>
          <DkButton variant="tonal" :loading="busy" :disabled="verifying" @click="onSaveCredentials">
            {{ t('traffic.dns.saveOnlyAction') }}
          </DkButton>
          <DkButton variant="filled" icon="shield-check" :loading="busy" :disabled="verifying" @click="onStartProvision">
            {{ t('traffic.dns.provisionAction') }}
          </DkButton>
        </div>

        <div v-if="verifyResult" class="nc-verify-box">
          <DkBanner
            :tone="verifyResult.valid ? 'success' : 'warning'"
            :title="verifyResult.valid ? t('traffic.dns.verifyPassTitle') : t('traffic.dns.verifyFailTitle')"
            :description="verifyResult.detail || t('traffic.dns.verifyTokenStatus', { status: verifyResult.token_status })"
          />
          <DkKeyValue
            :columns="2"
            :items="[
              { key: 'status', label: t('traffic.dns.verifyStatusLabel'), value: verifyResult.token_status },
              ...(verifyResult.expires_on ? [{ key: 'expires', label: t('traffic.dns.verifyExpiresLabel'), value: formatDateTime(verifyResult.expires_on) }] : []),
            ]"
          />
          <div v-if="verifyResult.domains?.length" class="nc-status-rows">
            <DkTonalRow
              v-for="item in verifyResult.domains"
              :key="item.hostname"
              :label="item.hostname"
              :description="item.detail || [item.zone_id ? `Zone: ${item.zone_id}` : '', item.current_a_records?.length ? `A: ${item.current_a_records.join(', ')}` : '', item.current_aaaa_records?.length ? `AAAA: ${item.current_aaaa_records.join(', ')}` : ''].filter(Boolean).join(' · ') || '—'"
            >
              <div class="nc-row-badges">
                <DkCopyable v-if="item.zone_id" :value="item.zone_id" size="xs" />
                <DkBadge :tone="item.accessible ? 'success' : 'danger'" size="sm">
                  {{ item.accessible ? t('traffic.dns.zoneAccessible') : t('traffic.dns.zoneUnavailable') }}
                </DkBadge>
              </div>
            </DkTonalRow>
          </div>
        </div>
      </DkSettingGroup>

      <DkSettingGroup
        icon="layers"
        :title="t('traffic.dns.quickLinksTitle')"
        :description="t('traffic.dns.quickLinksDesc')"
      >
        <DkGrid :cols="2" gap="md">
          <DkElevatedCard>
            <div class="nc-site-card__head">
              <h3>{{ t('traffic.dns.webServicesCardTitle') }}</h3>
              <DkBadge tone="info" size="sm">443</DkBadge>
            </div>
            <p class="nc-site-card__desc">{{ t('traffic.dns.webServicesCardDesc') }}</p>
            <div class="nc-site-card__foot">
              <DkButton variant="filled" size="sm" icon="globe" @click="router.push('/config/node?view=web')">
                {{ t('traffic.dns.openWebServicesAction') }}
              </DkButton>
              <DkButton variant="text" size="sm" icon="sparkles" @click="router.push('/config/presets')">
                {{ t('traffic.dns.openPresetsAction') }}
              </DkButton>
            </div>
          </DkElevatedCard>

          <DkElevatedCard>
            <div class="nc-site-card__head">
              <h3>{{ t('traffic.dns.nodeConfigCardTitle') }}</h3>
              <DkBadge tone="neutral" size="sm">node.toml</DkBadge>
            </div>
            <p class="nc-site-card__desc">{{ t('traffic.dns.nodeConfigCardDesc') }}</p>
            <div class="nc-site-card__foot">
              <DkButton variant="tonal" size="sm" icon="sliders" @click="router.push('/config/node?view=editor')">
                {{ t('traffic.dns.openNodeConfigAction') }}
              </DkButton>
              <DkButton variant="text" size="sm" icon="archive" @click="router.push('/config/node?view=revisions')">
                {{ t('traffic.dns.openRevisionsAction') }}
              </DkButton>
            </div>
          </DkElevatedCard>
        </DkGrid>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-status-rows {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-preflight-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.nc-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 10px;
  margin-top: 12px;
}
.nc-verify-box {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: 16px;
}
.nc-row-badges {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nc-token-input-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  width: 100%;
}
.nc-token-input-row > :last-child {
  flex: 1 1 220px;
}
.nc-site-card__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nc-site-card__head h3 {
  margin: 0;
  font-size: var(--dk-text-md);
  font-weight: var(--dk-weight-semibold);
}
.nc-site-card__desc {
  margin: 8px 0 12px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
  line-height: 1.5;
}
.nc-site-card__foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 10px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}
</style>
