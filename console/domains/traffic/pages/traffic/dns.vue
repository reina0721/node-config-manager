<script setup lang="ts">
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { isApiError } from '~/sdk'
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkField,
  DkKeyValue,
  DkSettingGroup,
  DkSettingRow,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import {
  fetchDns,
  updateDns,
  verifyDnsToken,
  type DnsVerifyResponse,
} from '../../api/trafficApi.ts'

const { t, tError, formatDateTime } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()

const query = useQuery({
  queryKey: ['nodectl', 'dns'],
  queryFn: fetchDns,
})

const payload = computed(() => query.data.value?.data)

const cloudflareToken = ref('')
const acmeEmail = ref('')
const busy = ref(false)
const verifying = ref(false)
const lastMessage = ref<string | null>(null)
const lastError = ref<{ title: string; detail?: string } | null>(null)
const verifyResult = ref<DnsVerifyResponse | null>(null)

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
      cloudflare_token: cloudflareToken.value.trim() || null,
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

async function save(provision: boolean) {
  busy.value = true
  lastMessage.value = null
  lastError.value = null
  try {
    const res = await updateDns({
      cloudflare_token: cloudflareToken.value.trim() || null,
      acme_email: acmeEmail.value.trim() || null,
      provision,
    })
    cloudflareToken.value = ''
    if (provision && res.data.provisioned) {
      lastMessage.value = res.data.provisioned
      toast.success(t('traffic.dns.provisionSuccess'))
    } else {
      toast.success(t('traffic.dns.credentialsSaved'))
    }
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'dns'] })
  } catch (err) {
    recordError(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('traffic.dns.title')" :description="t('traffic.dns.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('traffic.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkBanner
        v-if="lastMessage"
        tone="success"
        :title="t('traffic.dns.syncSuccessTitle')"
        :description="lastMessage"
      />

      <DkBanner
        v-if="lastError"
        tone="danger"
        :title="lastError.title"
        :description="lastError.detail"
      />

      <DkSettingGroup
        icon="globe"
        :title="t('traffic.dns.statusTitle')"
        :description="t('traffic.dns.statusDesc')"
      >
        <DkKeyValue
          :items="[
            { key: 'domain', label: t('traffic.dns.primaryDomain'), value: payload?.domain || '—' },
            { key: 'reality', label: t('traffic.dns.realityDomain'), value: payload?.reality_domain || '—' },
          ]"
        />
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
        icon="key"
        :title="t('traffic.dns.provisionTitle')"
        :description="t('traffic.dns.provisionDesc')"
      >
        <DkSettingRow
          :title="t('traffic.dns.cfTokenLabel')"
          :description="t('traffic.dns.cfTokenInputDesc')"
        >
          <DkField
            v-model="cloudflareToken"
            type="password"
            :placeholder="t('traffic.dns.cfTokenPlaceholder')"
            autocomplete="off"
          />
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
          <DkButton variant="tonal" :loading="busy" :disabled="verifying" @click="save(false)">
            {{ t('traffic.dns.saveOnlyAction') }}
          </DkButton>
          <DkButton variant="filled" icon="shield-check" :loading="busy" :disabled="verifying" @click="save(true)">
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
              :description="item.detail || (item.zone_id ? `Zone ID: ${item.zone_id}` : '—')"
            >
              <DkBadge :tone="item.accessible ? 'success' : 'danger'" size="sm">
                {{ item.accessible ? t('traffic.dns.zoneAccessible') : t('traffic.dns.zoneUnavailable') }}
              </DkBadge>
            </DkTonalRow>
          </div>
        </div>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-status-rows {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 12px;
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
</style>
