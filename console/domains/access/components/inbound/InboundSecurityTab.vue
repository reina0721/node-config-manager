<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkCheckbox,
  DkCollapse,
  DkCopyable,
  DkField,
  DkSection,
  DkSegmentedControl,
  DkSelect,
  DkSwitch,
  DkTonalRow,
  type DkSegmentOption,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import type { KeygenKind, Security } from '../../api/accessApi.ts'
import {
  hasCustomTlsCert,
  hasRealityLimits,
  TLS_ALPN_OPTIONS,
  TLS_CURVE_OPTIONS,
  type InboundSecurityDraft,
} from './inboundFormModel.ts'

const props = defineProps<{
  security: Security
  securityOptions: DkSegmentOption[]
  isSharedHttps: boolean
  securityNotice?: string
  overviewDomain: string
  keygenBusy: KeygenKind | null
  realityPublicKey: string
  mldsa65Verify: string
  echConfigList: string
}>()

const emit = defineEmits<{
  'update:security': [value: string]
  keygen: [kind: KeygenKind]
}>()

const draft = defineModel<InboundSecurityDraft>('draft', { required: true })
const xver = defineModel<string>('xver', { required: true })
const realityTarget = defineModel<string>('realityTarget', { required: true })
const realityServerNames = defineModel<string>('realityServerNames', { required: true })
const realityPrivateKey = defineModel<string>('realityPrivateKey', { required: true })
const realityShortId = defineModel<string>('realityShortId', { required: true })
const mldsa65Seed = defineModel<string>('mldsa65Seed', { required: true })

const { t } = useConsoleI18n()

const showCustomCert = ref(false)
const showRealityLimits = ref(false)

watch(
  () => draft.value,
  (next) => {
    showCustomCert.value = hasCustomTlsCert(next)
    showRealityLimits.value = hasRealityLimits(next)
  },
  { immediate: true },
)

const isTls = computed(() => props.security === 'tls')
const isReality = computed(() => props.security === 'reality')

const xverOptions = computed<DkSelectOption[]>(() => [
  { value: '0', label: t('access.inbounds.xverOffOption') },
  { value: '1', label: '1 (PROXY v1)' },
  { value: '2', label: '2 (PROXY v2)' },
])

const tlsVersionOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.common.default') },
  { value: '1.2', label: 'TLS 1.2' },
  { value: '1.3', label: 'TLS 1.3' },
])

function toggleArrayItem(arr: string[], item: string, checked: boolean): string[] {
  if (checked) return arr.includes(item) ? arr : [...arr, item]
  return arr.filter(v => v !== item)
}

function toggleAlpn(alpn: string, checked: boolean) {
  draft.value.tls_alpn = toggleArrayItem(draft.value.tls_alpn, alpn, checked)
}

function toggleCurve(curve: string, checked: boolean) {
  draft.value.tls_curve_preferences = toggleArrayItem(draft.value.tls_curve_preferences, curve, checked)
}
</script>

<template>
  <div class="nc-tab-pane">
    <DkBanner
      v-if="isSharedHttps"
      tone="info"
      :title="t('access.inbounds.sharedHttpsSecurityBannerTitle')"
      :description="t('access.inbounds.sharedHttpsSecurityBannerDesc')"
    />

    <DkBanner
      v-if="securityNotice"
      tone="info"
      :title="securityNotice"
    />

    <DkSegmentedControl
      v-if="!isSharedHttps"
      :model-value="security"
      :label="t('access.inbounds.securityLabel')"
      :options="securityOptions"
      @update:model-value="v => emit('update:security', v)"
    />

    <DkSelect
      v-if="!isSharedHttps && (isReality || isTls)"
      v-model="xver"
      :label="t('access.inbounds.xverLabel')"
      :options="xverOptions"
    />

    <!-- TLS -->
    <template v-if="!isSharedHttps && isTls">
      <DkTonalRow
        :label="t('access.inbounds.tlsCertStatusTitle')"
        :description="t('access.inbounds.tlsCertStatusDesc', { domain: overviewDomain || '-' })"
      >
        <DkBadge tone="success" size="sm">{{ t('access.inbounds.securityOptionTls') }}</DkBadge>
      </DkTonalRow>

      <div class="nc-grid-2">
        <DkField
          v-model="draft.tls_server_name"
          :label="t('access.inbounds.tlsServerNameLabel')"
          :placeholder="overviewDomain || 'example.com'"
        />
        <DkField
          v-model="draft.tls_cipher_suites"
          :label="t('access.inbounds.tlsCipherSuitesLabel')"
          :placeholder="t('access.common.optional')"
        />
        <DkSelect
          v-model="draft.tls_min_version"
          :label="t('access.inbounds.tlsMinVersionLabel')"
          :options="tlsVersionOptions"
        />
        <DkSelect
          v-model="draft.tls_max_version"
          :label="t('access.inbounds.tlsMaxVersionLabel')"
          :options="tlsVersionOptions"
        />
      </div>

      <DkSection :title="t('access.inbounds.tlsAlpnLabel')" surface="low" padding="sm">
        <div class="nc-check-row">
          <DkCheckbox
            v-for="alpn in TLS_ALPN_OPTIONS"
            :key="alpn"
            :model-value="draft.tls_alpn.includes(alpn)"
            :label="alpn"
            @update:model-value="checked => toggleAlpn(alpn, checked)"
          />
        </div>
      </DkSection>

      <DkSection :title="t('access.inbounds.tlsCurvePrefsLabel')" surface="low" padding="sm">
        <div class="nc-check-row">
          <DkCheckbox
            v-for="curve in TLS_CURVE_OPTIONS"
            :key="curve"
            :model-value="draft.tls_curve_preferences.includes(curve)"
            :label="curve"
            @update:model-value="checked => toggleCurve(curve, checked)"
          />
        </div>
      </DkSection>

      <div class="nc-grid-2">
        <DkSwitch
          v-model="draft.tls_reject_unknown_sni"
          justify="between"
          :label="t('access.inbounds.tlsRejectUnknownSniLabel')"
        />
        <DkSwitch
          v-model="draft.tls_enable_session_resumption"
          justify="between"
          :label="t('access.inbounds.tlsSessionResumptionLabel')"
        />
      </div>

      <DkSection :title="t('access.inbounds.tlsEchSectionTitle')">
        <div class="nc-keygen-field-row">
          <DkField
            v-model="draft.tls_ech_server_keys"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.tlsEchServerKeysLabel')"
            :placeholder="t('access.inbounds.tlsEchPlaceholder')"
          />
          <DkButton
            variant="tonal"
            size="sm"
            icon="sparkles"
            :loading="keygenBusy === 'ech'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'ech')"
          >
            {{ t('access.inbounds.keygenEchAction') }}
          </DkButton>
        </div>
        <div v-if="echConfigList" class="nc-keygen-output">
          <div class="nc-keygen-item">
            <span class="nc-keygen-item__label">{{ t('access.inbounds.tlsEchConfigListLabel') }}</span>
            <DkCopyable class="nc-keygen-item__value" :value="echConfigList" :truncate="false" mono>
              <code class="nc-keygen-item__code">{{ echConfigList }}</code>
            </DkCopyable>
          </div>
        </div>
      </DkSection>

      <DkSection :title="t('access.inbounds.tlsCustomCertTitle')" surface="low" padding="sm">
        <template #actions>
          <DkButton
            variant="text"
            size="sm"
            :icon="showCustomCert ? 'chevron-up' : 'chevron-down'"
            @click="showCustomCert = !showCustomCert"
          >
            {{ showCustomCert ? t('access.inbounds.collapseSection') : t('access.inbounds.expandSection') }}
          </DkButton>
        </template>
        <DkCollapse :open="showCustomCert">
          <div class="nc-grid-2 nc-pt">
            <DkField v-model="draft.tls_cert_file" :label="t('access.inbounds.tlsCertFileLabel')" placeholder="/etc/ssl/cert.pem" />
            <DkField v-model="draft.tls_key_file" :label="t('access.inbounds.tlsKeyFileLabel')" placeholder="/etc/ssl/key.pem" />
            <DkField v-model="draft.tls_ocsp_stapling" type="number" :label="t('access.inbounds.tlsOcspStaplingLabel')" placeholder="3600" />
          </div>
        </DkCollapse>
      </DkSection>
    </template>

    <!-- REALITY -->
    <template v-if="isReality">
      <DkField
        v-model="realityTarget"
        :label="t('access.inbounds.realityTargetLabel')"
        :placeholder="t('access.inbounds.realityTargetPlaceholder')"
      />
      <DkField
        v-model="realityServerNames"
        type="textarea"
        :rows="2"
        :label="t('access.inbounds.realityServerNamesLabel')"
        :placeholder="t('access.inbounds.realityServerNamesPlaceholder')"
        :supporting-text="t('access.inbounds.realityServerNamesHint')"
      />
      <DkTonalRow
        :label="t('access.inbounds.realityKeyStatusTitle')"
        :description="t('access.inbounds.realityKeyStatusDesc')"
      >
        <DkBadge tone="info" size="sm">{{ t('access.inbounds.pqSafeBadge') }}</DkBadge>
      </DkTonalRow>

      <DkSection :title="t('access.inbounds.keygenSectionTitle')">
        <div class="nc-keygen-field-row">
          <DkField
            v-model="realityPrivateKey"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.keygenPrivateKeyLabel')"
            :placeholder="t('access.inbounds.keygenPrivateKeyPlaceholder')"
          />
          <DkButton
            variant="tonal"
            size="sm"
            icon="key-round"
            :loading="keygenBusy === 'x25519'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'x25519')"
          >
            {{ t('access.inbounds.keygenGenerateAction') }}
          </DkButton>
        </div>
        <div v-if="realityPublicKey" class="nc-keygen-output">
          <div class="nc-keygen-item">
            <span class="nc-keygen-item__label">{{ t('access.inbounds.keygenPublicKeyLabel') }}</span>
            <DkCopyable class="nc-keygen-item__value" :value="realityPublicKey" :truncate="false" mono>
              <code class="nc-keygen-item__code">{{ realityPublicKey }}</code>
            </DkCopyable>
          </div>
        </div>

        <div class="nc-keygen-field-row">
          <DkField
            v-model="realityShortId"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.keygenShortIdLabel')"
            :placeholder="t('access.inbounds.keygenShortIdPlaceholder')"
          />
          <DkButton
            variant="tonal"
            size="sm"
            icon="sparkles"
            :loading="keygenBusy === 'short_id'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'short_id')"
          >
            {{ t('access.inbounds.keygenGenerateAction') }}
          </DkButton>
        </div>

        <div class="nc-keygen-field-row">
          <DkField
            v-model="mldsa65Seed"
            class="nc-keygen-field-row__input"
            :label="t('access.inbounds.keygenMldsa65SeedLabel')"
            :placeholder="t('access.inbounds.keygenMldsa65Placeholder')"
          />
          <DkButton
            variant="tonal"
            size="sm"
            icon="shield-check"
            :loading="keygenBusy === 'mldsa65'"
            :disabled="keygenBusy !== null"
            @click="emit('keygen', 'mldsa65')"
          >
            {{ t('access.inbounds.keygenMldsa65Action') }}
          </DkButton>
        </div>
        <div v-if="mldsa65Verify" class="nc-keygen-output">
          <div class="nc-keygen-item">
            <span class="nc-keygen-item__label">{{ t('access.inbounds.keygenMldsa65VerifyLabel') }}</span>
            <DkCopyable class="nc-keygen-item__value" :value="mldsa65Verify" :truncate="false" mono>
              <code class="nc-keygen-item__code">{{ mldsa65Verify }}</code>
            </DkCopyable>
          </div>
        </div>
      </DkSection>

      <div class="nc-grid-2">
        <DkField v-model="draft.reality_min_client_ver" :label="t('access.inbounds.realityMinClientVerLabel')" placeholder="1.8.0" />
        <DkField v-model="draft.reality_max_client_ver" :label="t('access.inbounds.realityMaxClientVerLabel')" :placeholder="t('access.common.optional')" />
        <DkField v-model="draft.reality_max_time_diff" type="number" :label="t('access.inbounds.realityMaxTimeDiffLabel')" placeholder="60000" />
        <DkField v-model="draft.reality_spider_x" :label="t('access.inbounds.realitySpiderXLabel')" placeholder="/" />
      </div>

      <DkSwitch
        v-model="draft.reality_show"
        justify="between"
        :label="t('access.inbounds.realityShowLabel')"
      />

      <DkSection :title="t('access.inbounds.realityLimitFallbackTitle')" surface="low" padding="sm">
        <template #actions>
          <DkButton
            variant="text"
            size="sm"
            :icon="showRealityLimits ? 'chevron-up' : 'chevron-down'"
            @click="showRealityLimits = !showRealityLimits"
          >
            {{ showRealityLimits ? t('access.inbounds.collapseSection') : t('access.inbounds.expandSection') }}
          </DkButton>
        </template>
        <DkCollapse :open="showRealityLimits">
          <div class="nc-sub-pane">
            <span class="nc-sub-label">{{ t('access.inbounds.realityLimitUploadLabel') }}</span>
            <div class="nc-grid-3">
              <DkField v-model="draft.reality_limit_upload_after" type="number" :label="t('access.inbounds.limitAfterBytesLabel')" placeholder="0" />
              <DkField v-model="draft.reality_limit_upload_bps" type="number" :label="t('access.inbounds.limitBytesPerSecLabel')" placeholder="0" />
              <DkField v-model="draft.reality_limit_upload_burst" type="number" :label="t('access.inbounds.limitBurstBpsLabel')" placeholder="0" />
            </div>

            <span class="nc-sub-label">{{ t('access.inbounds.realityLimitDownloadLabel') }}</span>
            <div class="nc-grid-3">
              <DkField v-model="draft.reality_limit_download_after" type="number" :label="t('access.inbounds.limitAfterBytesLabel')" placeholder="0" />
              <DkField v-model="draft.reality_limit_download_bps" type="number" :label="t('access.inbounds.limitBytesPerSecLabel')" placeholder="0" />
              <DkField v-model="draft.reality_limit_download_burst" type="number" :label="t('access.inbounds.limitBurstBpsLabel')" placeholder="0" />
            </div>
          </div>
        </DkCollapse>
      </DkSection>
    </template>
  </div>
</template>

<style scoped>
.nc-tab-pane {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-sub-pane {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-top: 6px;
}
.nc-sub-label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 10px;
}
.nc-grid-3 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 8px;
}
.nc-check-row {
  display: flex;
  flex-wrap: wrap;
  gap: 16px;
  padding-top: 4px;
}
.nc-keygen-field-row {
  display: flex;
  align-items: flex-end;
  gap: 8px;
  margin-top: 8px;
}
.nc-keygen-field-row__input {
  flex: 1 1 auto;
  min-width: 0;
}
.nc-keygen-output {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 10px;
}
.nc-keygen-item {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 4px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}
.nc-keygen-item__label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-keygen-item__value {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
  width: 100%;
}
.nc-keygen-item__code {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  word-break: break-all;
  overflow-wrap: anywhere;
  line-height: 1.45;
}
.nc-pt {
  padding-top: 6px;
}
</style>
