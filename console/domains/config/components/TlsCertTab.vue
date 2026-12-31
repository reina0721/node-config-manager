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
  useToast,
} from '~/ui'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  fetchDnsStatus,
  fetchProvisionJob,
  fetchRecentProvisionJobs,
  startDnsProvision,
  updateDnsCredentials,
  verifyDnsToken,
  type DnsVerifyResponse,
  type JobStatusResponse,
  type NginxCertificatesSummary,
  type TlsCertInfo,
} from '../api/nginxApi.ts'

const props = defineProps<{
  certificates?: NginxCertificatesSummary
}>()

const { t, tError, formatDateTime } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const dnsQuery = useScopedQuery({
  queryKey: ['nodectl', 'dns'],
  queryFn: fetchDnsStatus,
})

const payload = computed(() => dnsQuery.data.value?.data)

const REDACTED_SENTINEL = '[REDACTED]'

const cloudflareToken = ref('')
const acmeEmail = ref('')
const busy = ref(false)
const verifying = ref(false)
const activeJob = ref<JobStatusResponse | null>(null)
const cutoverTransition = ref(false)
const lastError = ref<{ title: string; detail?: string } | null>(null)
const verifyResult = ref<DnsVerifyResponse | null>(null)
let pollTimer: ReturnType<typeof setTimeout> | null = null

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
    ? t('config.nginx.tls.cfTokenSavedPlaceholder')
    : t('config.nginx.tls.cfTokenPlaceholder'),
)

const acmeEmailPlaceholder = computed(() =>
  payload.value?.acme_email_configured
    ? t('config.nginx.tls.acmeEmailSavedPlaceholder')
    : t('config.nginx.tls.acmeEmailPlaceholder'),
)

function computeDaysRemaining(info?: TlsCertInfo | null): number | null {
  if (!info?.not_after) return null
  const ms = Date.parse(info.not_after)
  if (!Number.isFinite(ms)) return null
  return Math.floor((ms - Date.now()) / (1000 * 60 * 60 * 24))
}

function expiryTone(days: number | null): 'success' | 'warning' | 'danger' | 'neutral' {
  if (days === null) return 'neutral'
  if (days <= 7) return 'danger'
  if (days <= 30) return 'warning'
  return 'success'
}

const domainCertInfo = computed(() => props.certificates?.domain_cert_info ?? payload.value?.cert_info ?? null)
const domainCertPresent = computed(() =>
  props.certificates ? props.certificates.domain_cert_present : Boolean(payload.value?.tls_cert_present),
)
const domainDaysLeft = computed(() => computeDaysRemaining(domainCertInfo.value))

const ipCertInfo = computed(() => props.certificates?.ip_cert_info ?? null)
const ipCertPresent = computed(() => Boolean(props.certificates?.ip_cert_present))
const ipDaysLeft = computed(() => computeDaysRemaining(ipCertInfo.value))

function stopPolling() {
  if (pollTimer !== null) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
}

onBeforeUnmount(() => stopPolling())

onMounted(async () => {
  try {
    const ops = await fetchRecentProvisionJobs()
    const latest = ops?.data?.jobs?.find(j => j.kind === 'dns_tls_provision')
    if (latest && (latest.finished === null || latest.finished === undefined)) {
      activeJob.value = latest
      busy.value = true
      void pollProvisionJob(latest.id)
    }
  } catch {
    // best-effort hydration
  }
})

function recordError(err: unknown) {
  if (isApiError(err)) {
    const title = tError(err.code, err.message)
    const detail = err.message && err.message !== err.code && err.message !== title ? err.message : undefined
    lastError.value = { title, detail }
  } else {
    lastError.value = {
      title: err instanceof Error ? err.message : t('config.nginx.tls.requestFailed'),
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
      toast.success(t('config.nginx.tls.verifySuccess'))
    } else {
      toast.warning(t('config.nginx.tls.verifyInvalid'), res.detail ?? undefined)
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
    await updateDnsCredentials({
      cloudflare_token: sanitizeTokenInput(cloudflareToken.value),
      acme_email: acmeEmail.value.trim() || null,
      provision: false,
    })
    cloudflareToken.value = ''
    acmeEmail.value = ''
    toast.success(t('config.nginx.tls.credentialsSaved'))
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'dns'] })
  } catch (err) {
    recordError(err)
  } finally {
    busy.value = false
  }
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

let disposed = false
onBeforeUnmount(() => {
  disposed = true
  stopPolling()
})

async function pollProvisionJob(jobId: string) {
  stopPolling()
  if (disposed) return
  try {
    const status = await fetchProvisionJob(jobId)
    if (disposed) return
    activeJob.value = status
    if (status.finished === null || status.finished === undefined) {
      pollTimer = setTimeout(() => void pollProvisionJob(jobId), 1500)
      return
    }
    busy.value = false
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'dns'] })
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'nginx-overview'] })
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] })
    if (status.ok) {
      const result = status.result as { cutover_scheduled?: boolean } | null | undefined
      cutoverTransition.value = Boolean(result?.cutover_scheduled)
      toast.success(t('config.nginx.tls.provisionSuccess'))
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
      toast.success(t('config.nginx.tls.cutoverTitle'))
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
    acmeEmail.value = ''
    void jobTracker.pollJob(task.job)
    await pollProvisionJob(task.job)
  } catch (err) {
    busy.value = false
    recordError(err)
  }
}

function stepLabel(stepId: string): string {
  return t(`config.nginx.tls.step.${stepId}`)
}

function stepStatusLabel(status: string): string {
  switch (status) {
    case 'done':
      return t('config.nginx.tls.stepStatus.done')
    case 'failed':
      return t('config.nginx.tls.stepStatus.failed')
    case 'running':
      return t('config.nginx.tls.stepStatus.running')
    case 'skipped':
      return t('config.nginx.tls.stepStatus.skipped')
    default:
      return t('config.nginx.tls.stepStatus.pending')
  }
}

function stepTone(status: string): 'success' | 'danger' | 'info' | 'neutral' | 'warning' {
  if (status === 'done') return 'success'
  if (status === 'failed') return 'danger'
  if (status === 'running') return 'info'
  if (status === 'skipped') return 'neutral'
  return 'warning'
}
</script>

<template>
  <DkAsyncBoundary
    :loading="dnsQuery.isPending.value || dnsQuery.isFetching.value"
    :has-data="Boolean(dnsQuery.data.value || certificates)"
    :resolved="dnsQuery.isSuccess.value"
    :error="dnsQuery.error.value"
    skeleton-variant="detail"
    show-progress
    @retry="dnsQuery.refetch()"
  >
    <div class="nc-tls-tab">
      <DkBanner
        v-if="lastError"
        tone="danger"
        :title="lastError.title"
        :description="lastError.detail"
      />

      <DkBanner
        v-if="cutoverTransition && domainConsoleUrl"
        tone="success"
        :title="t('config.nginx.tls.cutoverTitle')"
        :description="t('config.nginx.tls.cutoverDesc', { url: domainConsoleUrl })"
      >
        <template #actions>
          <DkButton variant="filled" size="sm" icon="external-link" @click="openDomainConsole">
            {{ t('config.nginx.tls.openDomainConsole') }}
          </DkButton>
        </template>
      </DkBanner>

      <DkSettingGroup
        v-if="activeJob"
        icon="activity"
        :title="t('config.nginx.tls.jobTitle')"
        :description="activeJob.id.slice(0, 16)"
      >
        <template #badge>
          <DkBadge
            :tone="activeJob.ok === true ? 'success' : activeJob.ok === false ? 'danger' : 'info'"
            size="sm"
          >
            {{
              activeJob.ok === true
                ? t('config.nginx.tls.jobDone')
                : activeJob.ok === false
                  ? t('config.nginx.tls.jobFailed')
                  : t('config.nginx.tls.jobRunning')
            }}
          </DkBadge>
        </template>
        <template v-if="activeJob.ok && domainConsoleUrl" #actions>
          <DkButton variant="filled" size="sm" icon="external-link" @click="openDomainConsole">
            {{ t('config.nginx.tls.openDomainConsole') }}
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

      <!-- CERTIFICATE CARDS -->
      <DkGrid :cols="2" gap="md">
        <DkElevatedCard>
          <div class="nc-cert-card__head">
            <h3>{{ t('config.nginx.tls.domainCertTitle') }}</h3>
            <div class="nc-row-badges">
              <DkBadge :tone="domainCertPresent ? 'success' : 'warning'" size="sm">
                {{ domainCertPresent ? t('config.nginx.tls.certReady') : t('config.nginx.tls.certPending') }}
              </DkBadge>
              <DkBadge v-if="domainDaysLeft !== null" :tone="expiryTone(domainDaysLeft)" size="sm">
                {{ t('config.nginx.tls.daysRemaining', { days: domainDaysLeft }) }}
              </DkBadge>
            </div>
          </div>
          <DkKeyValue
            :columns="1"
            :items="[
              { key: 'subject', label: t('config.nginx.tls.certSubject'), value: domainCertInfo?.subject || payload?.domain || '—', mono: true },
              { key: 'issuer', label: t('config.nginx.tls.certIssuer'), value: domainCertInfo?.issuer || '—', mono: true },
              { key: 'notAfter', label: t('config.nginx.tls.certNotAfter'), value: domainCertInfo?.not_after || '—', mono: true },
              { key: 'sans', label: 'SANs', value: domainCertInfo?.sans?.join(', ') || '—', mono: true },
              { key: 'dir', label: t('config.nginx.tls.certDir'), value: certificates?.domain_cert_dir || '—', mono: true },
            ]"
          />
        </DkElevatedCard>

        <DkElevatedCard>
          <div class="nc-cert-card__head">
            <h3>{{ t('config.nginx.tls.ipCertTitle') }}</h3>
            <div class="nc-row-badges">
              <DkBadge :tone="ipCertPresent ? 'success' : 'neutral'" size="sm">
                {{ ipCertPresent ? t('config.nginx.tls.certReady') : t('config.nginx.tls.certPending') }}
              </DkBadge>
              <DkBadge v-if="ipDaysLeft !== null" :tone="expiryTone(ipDaysLeft)" size="sm">
                {{ t('config.nginx.tls.daysRemaining', { days: ipDaysLeft }) }}
              </DkBadge>
            </div>
          </div>
          <DkKeyValue
            :columns="1"
            :items="[
              { key: 'subject', label: t('config.nginx.tls.certSubject'), value: ipCertInfo?.subject || '—', mono: true },
              { key: 'issuer', label: t('config.nginx.tls.certIssuer'), value: ipCertInfo?.issuer || '—', mono: true },
              { key: 'notAfter', label: t('config.nginx.tls.certNotAfter'), value: ipCertInfo?.not_after || '—', mono: true },
              { key: 'dir', label: t('config.nginx.tls.certDir'), value: certificates?.ip_cert_dir || '—', mono: true },
            ]"
          />
        </DkElevatedCard>
      </DkGrid>

      <!-- DNS & ACME PROVISIONING -->
      <DkSettingGroup
        icon="key"
        :title="t('config.nginx.tls.provisionTitle')"
        :description="t('config.nginx.tls.provisionDesc')"
      >
        <DkSettingRow
          :title="t('config.nginx.tls.cfTokenLabel')"
          :description="t('config.nginx.tls.cfTokenInputDesc')"
        >
          <div class="nc-token-input-row">
            <DkBadge :tone="payload?.cloudflare_token_configured ? 'success' : 'neutral'" size="sm">
              {{ payload?.cloudflare_token_configured ? t('config.nginx.tls.cfTokenConfiguredBadge') : t('config.nginx.tls.cfTokenNotConfiguredBadge') }}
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
          :title="t('config.nginx.tls.acmeEmailInputLabel')"
          :description="t('config.nginx.tls.acmeEmailInputDesc')"
        >
          <div class="nc-token-input-row">
            <DkBadge :tone="payload?.acme_email_configured ? 'success' : 'neutral'" size="sm">
              {{ payload?.acme_email_configured ? t('config.nginx.tls.acmeEmailConfiguredBadge') : t('config.nginx.tls.acmeEmailNotConfiguredBadge') }}
            </DkBadge>
            <DkField
              v-model="acmeEmail"
              :placeholder="acmeEmailPlaceholder"
              autocomplete="off"
            />
          </div>
        </DkSettingRow>

        <div class="nc-actions">
          <DkButton
            variant="tonal"
            icon="check-circle"
            :loading="verifying"
            :disabled="busy || (!cloudflareToken.trim() && !payload?.cloudflare_token_configured)"
            @click="onVerifyToken"
          >
            {{ t('config.nginx.tls.verifyAction') }}
          </DkButton>
          <DkButton variant="tonal" :loading="busy" :disabled="verifying" @click="onSaveCredentials">
            {{ t('config.nginx.tls.saveOnlyAction') }}
          </DkButton>
          <DkButton variant="filled" icon="shield-check" :loading="busy" :disabled="verifying" @click="onStartProvision">
            {{ t('config.nginx.tls.provisionAction') }}
          </DkButton>
        </div>

        <div v-if="verifyResult" class="nc-verify-box">
          <DkBanner
            :tone="verifyResult.valid ? 'success' : 'warning'"
            :title="verifyResult.valid ? t('config.nginx.tls.verifyPassTitle') : t('config.nginx.tls.verifyFailTitle')"
            :description="verifyResult.detail || t('config.nginx.tls.verifyTokenStatus', { status: verifyResult.token_status })"
          />
          <DkKeyValue
            :columns="2"
            :items="[
              { key: 'status', label: t('config.nginx.tls.verifyStatusLabel'), value: verifyResult.token_status },
              ...(verifyResult.expires_on ? [{ key: 'expires', label: t('config.nginx.tls.verifyExpiresLabel'), value: formatDateTime(verifyResult.expires_on) }] : []),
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
                  {{ item.accessible ? t('config.nginx.tls.zoneAccessible') : t('config.nginx.tls.zoneUnavailable') }}
                </DkBadge>
              </div>
            </DkTonalRow>
          </div>
        </div>
      </DkSettingGroup>

      <DkSettingGroup
        v-if="payload?.preflight?.length"
        icon="cpu"
        :title="t('config.nginx.tls.preflightTitle')"
        :description="t('config.nginx.tls.preflightDesc')"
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
    </div>
  </DkAsyncBoundary>
</template>

<style scoped>
.nc-tls-tab {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.nc-cert-card__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 12px;
}

.nc-cert-card__head h3 {
  margin: 0;
  font-size: var(--dk-text-md);
  font-weight: var(--dk-weight-semibold);
}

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
  display: inline-flex;
  align-items: center;
  gap: 6px;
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
</style>
