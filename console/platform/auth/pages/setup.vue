<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkButton,
  DkElevatedCard,
  DkField,
  DkIcon,
  DkKeyValue,
  DkSelect,
  DkSwitch,
  useToast,
} from '~/ui'
import { computed, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import {
  useAuth,
  type DnsVerifyResponse,
  type JobStatusResponse,
  type JobStep,
  type SetupInitResponse,
  type SetupStatusResponse,
  type TlsBootstrapMode,
} from '../composables/useAuth.ts'

definePageMeta({ layout: false })

const auth = useAuth()
const router = useRouter()
const toast = useToast()
const { t } = useConsoleI18n()

const status = ref<SetupStatusResponse | null>(null)
const loadingStatus = ref(true)
const busy = ref(false)
const showOptional = ref(false)

const adminUsername = ref('admin')
const adminPassword = ref('')
const confirmPassword = ref('')
const domain = ref('')
const tlsMode = ref<TlsBootstrapMode>('config_only')
const preset = ref('dmit')
const ipv4 = ref('')
const ipv6 = ref('')
const realityDomain = ref('')
const cloudflareToken = ref('')
const acmeEmail = ref('')
const enableWebServices = ref(true)
const enableVlessEncryption = ref(true)
const enableWarp = ref(true)
const enableCnWarp = ref(true)
const enableDistribution = ref(true)
const verifyingToken = ref(false)
const tokenVerifyResult = ref<DnsVerifyResponse | null>(null)
const previewResult = ref<SetupInitResponse | null>(null)
const completedResult = ref<SetupInitResponse | null>(null)
const completedJob = ref<JobStatusResponse | null>(null)

const presetOptions = computed(() =>
  (status.value?.presets ?? []).map(p => ({
    value: p.id,
    label: p.default_active ? `${p.display_name} (${t('auth.setup.defaultTag')})` : p.display_name,
  })),
)

const tlsModeOptions = computed<Array<{ value: TlsBootstrapMode; label: string }>>(() => [
  { value: 'config_only', label: t('auth.setup.tlsModeConfigOnly') },
  { value: 'cloudflare_auto', label: t('auth.setup.tlsModeCloudflare') },
  { value: 'manual_http01', label: t('auth.setup.tlsModeHttp01') },
])

const selectedPreset = computed(() =>
  (status.value?.presets ?? []).find(p => p.id === preset.value) ?? status.value?.presets[0] ?? null,
)

watch(
  selectedPreset,
  (p) => {
    const wd = p?.wizard_defaults
    if (!wd) return
    enableWebServices.value = Boolean(wd.enable_web_services)
    enableVlessEncryption.value = wd.enable_vless_encryption ?? true
    enableWarp.value = Boolean(wd.enable_warp)
    enableCnWarp.value = Boolean(wd.enable_cn_warp)
    enableDistribution.value = wd.enable_distribution ?? true
  },
  { immediate: true },
)

const derivedDomains = computed(() => {
  const clean = domain.value.trim().toLowerCase()
  if (!clean || !clean.includes('.')) return null
  const labels = clean.split('.').filter(Boolean)
  if (labels.length < 2) return null
  const defaults = selectedPreset.value?.wizard_defaults
  const primaryPrefix = defaults?.primary_prefix || 'node'
  const realityPrefix = defaults?.reality_prefix || 'edge'
  const primary = labels.length === 2 ? `${primaryPrefix}.${clean}` : clean
  const baseRoot = labels.length === 2 ? clean : labels.slice(1).join('.')
  const firstLabel = labels[0] ?? ''
  const primaryDash = `${primaryPrefix}-`
  const derivedReality = labels.length >= 3 && firstLabel.startsWith(primaryDash) && firstLabel.length > primaryDash.length
    ? `${realityPrefix}-${firstLabel.slice(primaryDash.length)}.${baseRoot}`
    : `${realityPrefix}.${baseRoot}`
  const reality = realityDomain.value.trim().toLowerCase() || derivedReality
  return { primary, reality }
})

async function onVerifyToken() {
  if (!cloudflareToken.value.trim()) {
    toast.warning(t('auth.setup.cfTokenRequired'))
    return
  }
  verifyingToken.value = true
  tokenVerifyResult.value = null
  try {
    const res = await auth.verifyCloudflareToken({
      cloudflare_token: cloudflareToken.value.trim(),
      domain: derivedDomains.value?.primary ?? (domain.value.trim() || null),
      reality_domain: derivedDomains.value?.reality ?? (realityDomain.value.trim() || null),
    })
    tokenVerifyResult.value = res
    if (res.valid) {
      toast.success(t('auth.setup.cfTokenValid'))
    } else {
      toast.warning(t('auth.setup.cfTokenInvalid'), res.detail ?? undefined)
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    verifyingToken.value = false
  }
}

function stepLabel(stepId: string): string {
  switch (stepId) {
    case 'config':
      return t('auth.setup.stepConfig')
    case 'dependencies':
      return t('auth.setup.stepDependencies')
    case 'dns_tls':
      return t('auth.setup.stepDnsTls')
    case 'render_verify':
      return t('auth.setup.stepRenderVerify')
    case 'cutover':
      return t('auth.setup.stepCutover')
    default:
      return stepId
  }
}

function stepTone(step: JobStep): 'success' | 'warning' | 'danger' | 'info' | 'neutral' {
  switch (step.status) {
    case 'done':
      return 'success'
    case 'running':
      return 'info'
    case 'failed':
      return 'danger'
    case 'skipped':
      return 'neutral'
    default:
      return 'warning'
  }
}

function stepStatusText(step: JobStep): string {
  switch (step.status) {
    case 'done':
      return t('auth.setup.stepStatusDone')
    case 'running':
      return t('auth.setup.stepStatusRunning')
    case 'failed':
      return t('auth.setup.stepStatusFailed')
    case 'skipped':
      return t('auth.setup.stepStatusSkipped')
    default:
      return t('auth.setup.stepStatusPending')
  }
}

onMounted(async () => {
  loadingStatus.value = true
  try {
    const res = await auth.fetchSetupStatus(true)
    status.value = res
    if (res) {
      preset.value = res.default_preset || 'dmit'
      if (res.detected_ipv4.length === 1 && res.detected_ipv4[0]) {
        ipv4.value = res.detected_ipv4[0]
      }
      if (res.detected_ipv6.length === 1 && res.detected_ipv6[0]) {
        ipv6.value = res.detected_ipv6[0]
      }
      if (res.configured) {
        await router.replace('/')
      }
    }
  } catch (err) {
    reportApiErrorToast(err, t('auth.setup.loadFailed'))
  } finally {
    loadingStatus.value = false
  }
})

async function submit(execute: boolean) {
  if (execute) {
    if (adminUsername.value.trim().length < 3) {
      toast.warning(t('auth.setup.usernameRequired'))
      return
    }
    if (adminPassword.value.length < 8) {
      toast.warning(t('auth.setup.passwordTooShort'))
      return
    }
    if (adminPassword.value !== confirmPassword.value) {
      toast.warning(t('auth.setup.passwordMismatch'))
      return
    }
  }
  if (!domain.value.trim()) {
    toast.warning(t('auth.setup.domainRequired'))
    return
  }
  if (execute && tlsMode.value === 'cloudflare_auto' && !cloudflareToken.value.trim()) {
    toast.warning(t('auth.setup.cfTokenRequired'))
    return
  }
  busy.value = true
  try {
    const res = await auth.initializeNodeSetup({
      admin_username: execute ? adminUsername.value.trim() : null,
      admin_password: execute ? adminPassword.value : null,
      domain: domain.value.trim(),
      preset: preset.value || null,
      reality_domain: realityDomain.value.trim() || null,
      ipv4: ipv4.value.trim() || null,
      ipv6: ipv6.value.trim() || null,
      cloudflare_token: cloudflareToken.value.trim() || null,
      acme_email: acmeEmail.value.trim() || null,
      tls_mode: tlsMode.value,
      enable_web_services: enableWebServices.value,
      enable_vless_encryption: enableVlessEncryption.value,
      enable_warp: enableWarp.value,
      enable_cn_warp: enableCnWarp.value,
      enable_distribution: enableDistribution.value,
      execute,
    })
    previewResult.value = res
    if (execute) {
      completedResult.value = res
      if (res.job_id) {
        try {
          completedJob.value = await auth.fetchSetupJob(res.job_id)
        } catch {
          completedJob.value = null
        }
      }
      toast.success(t('auth.setup.initializedSuccess'))
      if (!res.cutover_required && !completedJob.value?.steps?.length) {
        await router.replace('/')
      }
    } else {
      toast.success(t('auth.setup.previewReady'))
    }
  } catch (err) {
    reportApiErrorToast(err, t('auth.setup.initFailed'))
  } finally {
    busy.value = false
  }
}

async function openConsole() {
  if (completedResult.value?.cutover_required && completedResult.value.console_url) {
    window.location.href = completedResult.value.console_url
    return
  }
  await router.replace('/')
}
</script>

<template>
  <main class="nc-setup-page">
    <DkElevatedCard class="nc-setup-card">
      <div class="nc-setup-card__header">
        <span class="nc-setup-card__logo">
          <DkIcon name="sparkles" :size="22" />
        </span>
        <div>
          <h1 class="nc-setup-card__title">{{ t('auth.setup.title') }}</h1>
          <p class="nc-setup-card__sub">{{ t('auth.setup.subtitle') }}</p>
        </div>
      </div>

      <section v-if="completedResult" class="nc-setup-complete">
        <div class="nc-setup-complete__summary">
          <DkKeyValue
            :items="[
              { key: 'user', label: t('auth.username'), value: adminUsername.trim() },
              { key: 'domain', label: t('auth.setup.derivedPrimary'), value: completedResult.config.node.domain },
              { key: 'reality', label: t('auth.setup.derivedReality'), value: completedResult.config.node.reality_domain },
              ...(completedResult.console_url ? [{ key: 'console', label: t('auth.setup.consoleUrlLabel'), value: completedResult.console_url }] : []),
            ]"
          />
        </div>

        <ol v-if="completedJob?.steps?.length" class="nc-setup-steps">
          <li v-for="step in completedJob.steps" :key="step.id" class="nc-setup-step">
            <div class="nc-setup-step__main">
              <span class="nc-setup-step__label">{{ stepLabel(step.id) }}</span>
              <span v-if="step.detail" class="nc-setup-step__detail">{{ step.detail }}</span>
            </div>
            <DkBadge :tone="stepTone(step)">{{ stepStatusText(step) }}</DkBadge>
          </li>
        </ol>

        <div class="nc-setup-actions">
          <DkButton variant="filled" type="button" @click="openConsole">
            {{ completedResult.cutover_required ? t('auth.setup.openDomainConsole') : t('auth.setup.enterConsole') }}
          </DkButton>
        </div>
      </section>

      <form v-else class="nc-setup-card__form" @submit.prevent="submit(true)">
        <DkField
          v-model="adminUsername"
          :label="t('auth.username')"
          :placeholder="t('auth.usernamePlaceholder')"
          autocomplete="username"
        />

        <div class="nc-setup-row">
          <DkField
            v-model="adminPassword"
            type="password"
            :label="t('auth.password')"
            :placeholder="t('auth.setup.passwordPlaceholder')"
            autocomplete="new-password"
          />
          <DkField
            v-model="confirmPassword"
            type="password"
            :label="t('auth.setup.confirmPasswordLabel')"
            :placeholder="t('auth.setup.confirmPasswordPlaceholder')"
            autocomplete="new-password"
          />
        </div>

        <DkField
          v-model="domain"
          :label="t('auth.setup.domainLabel')"
          :placeholder="t('auth.setup.domainPlaceholder')"
          :supporting-text="t('auth.setup.domainHint')"
          autocomplete="off"
        />

        <div v-if="derivedDomains" class="nc-setup-derived">
          <DkKeyValue
            :items="[
              { key: 'primary', label: t('auth.setup.derivedPrimary'), value: derivedDomains.primary },
              { key: 'reality', label: t('auth.setup.derivedReality'), value: derivedDomains.reality },
            ]"
          />
        </div>

        <div class="nc-setup-stack">
          <div class="nc-setup-stack__head">
            <span class="nc-setup-stack__title">{{ t('auth.setup.stackTitle') }}</span>
            <DkBadge tone="info" size="sm">{{ preset }}</DkBadge>
          </div>
          <label class="nc-setup-toggle-row">
            <div class="nc-setup-toggle-row__text">
              <span class="nc-setup-toggle-row__label">{{ t('auth.setup.optWebServices') }}</span>
              <span class="nc-setup-toggle-row__desc">{{ t('auth.setup.optWebServicesDesc') }}</span>
            </div>
            <DkSwitch v-model="enableWebServices" :aria-label="t('auth.setup.optWebServices')" />
          </label>
          <label class="nc-setup-toggle-row">
            <div class="nc-setup-toggle-row__text">
              <span class="nc-setup-toggle-row__label">{{ t('auth.setup.optVlessEncryption') }}</span>
              <span class="nc-setup-toggle-row__desc">{{ t('auth.setup.optVlessEncryptionDesc') }}</span>
            </div>
            <DkSwitch v-model="enableVlessEncryption" :aria-label="t('auth.setup.optVlessEncryption')" />
          </label>
          <label class="nc-setup-toggle-row">
            <div class="nc-setup-toggle-row__text">
              <span class="nc-setup-toggle-row__label">{{ t('auth.setup.optWarp') }}</span>
              <span class="nc-setup-toggle-row__desc">{{ t('auth.setup.optWarpDesc') }}</span>
            </div>
            <DkSwitch v-model="enableWarp" :aria-label="t('auth.setup.optWarp')" />
          </label>
          <label class="nc-setup-toggle-row">
            <div class="nc-setup-toggle-row__text">
              <span class="nc-setup-toggle-row__label">{{ t('auth.setup.optCnWarp') }}</span>
              <span class="nc-setup-toggle-row__desc">{{ t('auth.setup.optCnWarpDesc') }}</span>
            </div>
            <DkSwitch v-model="enableCnWarp" :aria-label="t('auth.setup.optCnWarp')" />
          </label>
          <label class="nc-setup-toggle-row">
            <div class="nc-setup-toggle-row__text">
              <span class="nc-setup-toggle-row__label">{{ t('auth.setup.optDistribution') }}</span>
              <span class="nc-setup-toggle-row__desc">{{ t('auth.setup.optDistributionDesc') }}</span>
            </div>
            <DkSwitch v-model="enableDistribution" :aria-label="t('auth.setup.optDistribution')" />
          </label>
        </div>

        <div class="nc-setup-optional-toggle">
          <DkButton
            variant="text"
            type="button"
            @click="showOptional = !showOptional"
          >
            {{ showOptional ? t('auth.setup.hideOptional') : t('auth.setup.showOptional') }}
          </DkButton>
          <DkBadge tone="info">{{ t('auth.setup.minimalBadge') }}</DkBadge>
        </div>

        <div v-if="showOptional" class="nc-setup-optional-fields">
          <DkSelect
            v-model="tlsMode"
            :label="t('auth.setup.tlsModeLabel')"
            :options="tlsModeOptions"
          />
          <div v-if="tlsMode === 'cloudflare_auto'" class="nc-setup-cf-box">
            <DkField
              v-model="cloudflareToken"
              type="password"
              :label="t('auth.setup.cfTokenLabel')"
              :supporting-text="t('auth.setup.cfTokenHint')"
              autocomplete="off"
            />
            <div class="nc-setup-cf-actions">
              <DkButton
                variant="tonal"
                size="sm"
                type="button"
                icon="check-circle"
                :loading="verifyingToken"
                :disabled="!cloudflareToken.trim() || busy"
                @click="onVerifyToken"
              >
                {{ t('auth.setup.cfTokenVerifyAction') }}
              </DkButton>
              <DkBadge
                v-if="tokenVerifyResult"
                :tone="tokenVerifyResult.valid ? 'success' : 'danger'"
                size="sm"
              >
                {{ tokenVerifyResult.valid ? t('auth.setup.cfTokenValid') : (tokenVerifyResult.detail || t('auth.setup.cfTokenInvalid')) }}
              </DkBadge>
            </div>
          </div>
          <DkField
            v-if="tlsMode !== 'config_only'"
            v-model="acmeEmail"
            :label="t('auth.setup.acmeEmailLabel')"
            :placeholder="t('auth.setup.acmeEmailPlaceholder')"
            autocomplete="off"
          />
          <DkSelect
            v-if="presetOptions.length > 0"
            v-model="preset"
            :label="t('auth.setup.presetLabel')"
            :options="presetOptions"
          />
          <DkField
            v-model="ipv4"
            :label="t('auth.setup.ipv4Label')"
            :placeholder="t('auth.setup.ipv4Placeholder')"
            :supporting-text="status && status.detected_ipv4.length === 1 ? t('auth.setup.ipAutoDetected') : t('auth.setup.ipManualHint')"
            autocomplete="off"
          />
          <DkField
            v-model="ipv6"
            :label="t('auth.setup.ipv6Label')"
            :placeholder="t('auth.setup.ipv6Placeholder')"
            autocomplete="off"
          />
          <DkField
            v-model="realityDomain"
            :label="t('auth.setup.realityDomainLabel')"
            :placeholder="t('auth.setup.realityDomainPlaceholder')"
            autocomplete="off"
          />
        </div>

        <div v-if="previewResult && !previewResult.executed" class="nc-setup-preview">
          <DkKeyValue
            :items="[
              { key: 'preset', label: t('auth.setup.presetLabel'), value: previewResult.preset },
              { key: 'digest', label: t('auth.setup.planDigest'), value: previewResult.digest.slice(0, 16) },
              { key: 'domain', label: t('auth.setup.derivedPrimary'), value: previewResult.config.node.domain },
              { key: 'ipv4', label: t('auth.setup.ipv4Label'), value: previewResult.config.node.ipv4 },
            ]"
          />
        </div>

        <div class="nc-setup-actions">
          <DkButton
            variant="tonal"
            type="button"
            :disabled="loadingStatus || busy"
            @click="submit(false)"
          >
            {{ t('auth.setup.previewAction') }}
          </DkButton>
          <DkButton
            variant="filled"
            type="submit"
            :loading="busy"
            :disabled="loadingStatus"
          >
            {{ t('auth.setup.initializeAction') }}
          </DkButton>
        </div>
      </form>
    </DkElevatedCard>
  </main>
</template>

<style scoped>
.nc-setup-page {
  min-height: 100dvh;
  display: grid;
  place-items: center;
  padding: 24px;
  background: var(--dk-surface-canvas);
}
.nc-setup-card {
  width: min(560px, 100%);
  display: flex;
  flex-direction: column;
  gap: 20px;
}
.nc-setup-card__header {
  display: flex;
  align-items: center;
  gap: 14px;
}
.nc-setup-cf-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-setup-cf-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.nc-setup-card__logo {
  width: 44px;
  height: 44px;
  border-radius: var(--dk-radius-md);
  display: grid;
  place-items: center;
  background: var(--md-sys-color-primary);
  color: var(--md-sys-color-on-primary);
}
.nc-setup-card__title {
  margin: 0;
  font-size: 1.25rem;
  font-weight: 700;
}
.nc-setup-card__sub {
  margin: 2px 0 0;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-setup-card__form,
.nc-setup-complete {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-setup-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 12px;
}
.nc-setup-derived,
.nc-setup-preview,
.nc-setup-complete__summary {
  padding: 12px 14px;
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
}
.nc-setup-steps {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-setup-step {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
}
.nc-setup-step__main {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.nc-setup-step__label {
  font-size: var(--dk-text-sm);
  font-weight: 600;
}
.nc-setup-step__detail {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-setup-optional-toggle {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nc-setup-optional-fields {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding-top: 4px;
}
.nc-setup-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-surface-container-low);
}
.nc-setup-stack__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nc-setup-stack__title {
  font-size: var(--dk-text-sm);
  font-weight: 600;
}
.nc-setup-toggle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.nc-setup-toggle-row__text {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.nc-setup-toggle-row__label {
  font-size: var(--dk-text-sm);
  font-weight: 500;
}
.nc-setup-toggle-row__desc {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-setup-actions {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
  margin-top: 4px;
}
</style>
