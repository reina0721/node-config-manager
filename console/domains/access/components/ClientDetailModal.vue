<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkButton,
  DkCopyable,
  DkDialog,
  DkEmptyState,
  DkKeyValue,
  DkQrCode,
  DkSection,
  DkSelect,
  DkSpinner,
  DkTrafficPill,
  useToast,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import {
  fetchDeviceLinks,
  fetchShareLinks,
  type DeviceLinksResponse,
  type ProxyAccountSummary,
  type ProxyDeviceSummary,
  type ShareLinksResponse,
} from '../api/accessApi.ts'

const props = defineProps<{
  open: boolean
  account: ProxyAccountSummary | null
  devices: readonly ProxyDeviceSummary[]
  groupNames: readonly string[]
  statusLabel: string
  statusTone: 'success' | 'warning' | 'danger' | 'neutral'
  expiryText: string
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  'register-device': [account: ProxyAccountSummary]
}>()

const { t } = useConsoleI18n()
const toast = useToast()

const activeDevices = computed(() => props.devices.filter(d => d.active))
const selectedDeviceId = ref('')
const loading = ref(false)
const linksData = ref<DeviceLinksResponse['data'] | null>(null)
const shareLinks = ref<ShareLinksResponse | null>(null)

const deviceOptions = computed<DkSelectOption[]>(() =>
  activeDevices.value.map(d => ({
    value: d.id,
    label: `${d.label || d.id.slice(0, 8)} (${d.id.slice(0, 8)})`,
  })),
)

let requestSeq = 0

async function loadDeviceLinks(deviceId: string) {
  const seq = ++requestSeq
  if (!deviceId || !props.open) {
    linksData.value = null
    shareLinks.value = null
    loading.value = false
    return
  }
  loading.value = true
  try {
    const [devRes, shareRes] = await Promise.all([
      fetchDeviceLinks(deviceId),
      fetchShareLinks({ device_id: deviceId, include_qr: false }).catch(() => null),
    ])
    if (seq !== requestSeq || !props.open || selectedDeviceId.value !== deviceId) return
    linksData.value = devRes.data
    shareLinks.value = shareRes
  } catch (err) {
    if (seq !== requestSeq || !props.open) return
    reportApiErrorToast(err)
  } finally {
    if (seq === requestSeq) {
      loading.value = false
    }
  }
}

watch(
  () => [props.open, props.account?.id, activeDevices.value.map(d => d.id).join(',')] as const,
  ([isOpen]) => {
    if (!isOpen || !props.account) {
      requestSeq += 1
      selectedDeviceId.value = ''
      linksData.value = null
      shareLinks.value = null
      loading.value = false
      return
    }
    const firstActive = activeDevices.value[0]?.id ?? ''
    if (!selectedDeviceId.value || !activeDevices.value.some(d => d.id === selectedDeviceId.value)) {
      selectedDeviceId.value = firstActive
      return
    }
    void loadDeviceLinks(selectedDeviceId.value)
  },
  { immediate: true },
)

watch(selectedDeviceId, (id) => {
  if (!props.open) return
  if (id) {
    void loadDeviceLinks(id)
  } else {
    requestSeq += 1
    linksData.value = null
    shareLinks.value = null
    loading.value = false
  }
})

async function copyBundle() {
  const bundle = shareLinks.value?.bundle_base64
  if (!bundle) return
  try {
    await navigator.clipboard.writeText(bundle)
    toast.success(
      t('access.shareLinks.bundleCopiedToast', { count: shareLinks.value?.links.length ?? 0 }),
    )
  } catch {
    toast.error(t('access.common.copyFailed'))
  }
}
</script>

<template>
  <DkDialog
    :open="open"
    :title="account ? t('access.clients.detailModalTitle', { username: account.username }) : ''"
    size="lg"
    @update:open="v => emit('update:open', v)"
  >
    <div v-if="account" class="nc-client-modal">
      <div class="nc-client-modal__summary">
        <DkKeyValue
          :columns="2"
          :items="[
            { key: 'status', label: t('access.clients.detailStatusLabel'), value: statusLabel },
            { key: 'expiry', label: t('access.clients.detailExpiryLabel'), value: expiryText },
            { key: 'devices', label: t('access.clients.detailDevicesLabel'), value: `${account.device_count} / ${account.device_limit}` },
            { key: 'groups', label: t('access.clients.detailGroupsLabel'), value: groupNames.length ? groupNames.join(', ') : t('access.common.all') },
          ]"
        />
        <div class="nc-client-modal__traffic-row">
          <DkBadge :tone="statusTone" size="sm">{{ statusLabel }}</DkBadge>
          <DkTrafficPill
            :up-bytes="account.used_up_bytes ?? 0"
            :down-bytes="account.used_down_bytes ?? 0"
            :quota-bytes="account.quota_bytes ?? null"
            :online="(account.online_devices ?? 0) > 0"
          />
        </div>
      </div>

      <template v-if="activeDevices.length > 0">
        <DkSelect
          v-if="deviceOptions.length > 1"
          v-model="selectedDeviceId"
          :label="t('access.clients.detailSelectDeviceLabel')"
          :options="deviceOptions"
        />

        <div v-if="loading" class="nc-share-loading">
          <DkSpinner />
          <span class="nc-muted">{{ t('access.clients.directUriLoading') }}</span>
        </div>

        <template v-else-if="linksData">
          <DkSection :title="t('access.clients.subscriptionUrlsSection')">
            <div class="nc-sub-qr-row">
              <DkQrCode
                v-if="linksData.mihomo_weighted_url || linksData.xray_url"
                :value="linksData.mihomo_weighted_url || linksData.xray_url"
                :size="112"
                :label="t('access.clients.subQrLabel')"
              />
              <div class="nc-sub-qr-links">
                <DkCopyable :value="linksData.mihomo_weighted_url" mono />
                <DkCopyable :value="linksData.xray_url" mono />
              </div>
            </div>
          </DkSection>

          <DkSection :title="t('access.clients.directUriQrSection')">
            <template v-if="shareLinks && shareLinks.links.length > 0">
              <div class="nc-bundle-row">
                <DkBadge tone="info" size="sm">
                  {{ t('access.shareLinks.linksCount', { count: shareLinks.links.length }) }}
                </DkBadge>
                <DkButton variant="tonal" size="sm" icon="copy" @click="copyBundle">
                  {{ t('access.shareLinks.copyBundleAction') }}
                </DkButton>
              </div>
              <div class="nc-qr-list">
                <div
                  v-for="(item, idx) in shareLinks.links"
                  :key="`${item.remark}-${item.address}-${idx}`"
                  class="nc-qr-card"
                >
                  <DkQrCode
                    :value="item.uri"
                    :size="128"
                    :label="t('access.shareLinks.qrAlt', { remark: item.remark })"
                  />
                  <div class="nc-qr-meta">
                    <div class="nc-inline-row">
                      <strong>{{ item.remark }}</strong>
                      <DkBadge tone="info" size="sm">{{ item.scheme }}</DkBadge>
                      <DkBadge tone="neutral" size="sm">{{ item.security }}</DkBadge>
                    </div>
                    <DkCopyable :value="item.uri" mono />
                  </div>
                </div>
              </div>
            </template>
            <p v-else class="nc-muted">{{ t('access.shareLinks.emptyDesc') }}</p>
          </DkSection>
        </template>
      </template>

      <DkEmptyState
        v-else
        icon="smartphone"
        :title="t('access.clients.detailNoDevicesTitle')"
        :description="t('access.clients.detailNoDevicesDesc')"
      >
        <DkButton
          variant="filled"
          icon="plus"
          @click="() => { if (account) { emit('update:open', false); emit('register-device', account) } }"
        >
          {{ t('access.clients.detailRegisterDeviceAction') }}
        </DkButton>
      </DkEmptyState>
    </div>
  </DkDialog>
</template>

<style scoped>
.nc-client-modal {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.nc-client-modal__summary {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}
.nc-client-modal__traffic-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
.nc-share-loading {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 16px 0;
}
.nc-bundle-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.nc-qr-list {
  display: flex;
  flex-direction: column;
  gap: 10px;
  max-block-size: 360px;
  overflow-y: auto;
}
.nc-qr-card {
  display: flex;
  align-items: center;
  gap: 14px;
  padding: 10px 12px;
  border-radius: var(--dk-radius-md);
  border: 1px solid var(--md-sys-color-outline-variant);
  background: var(--dk-surface-card);
}
.nc-sub-qr-row {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
}
.nc-sub-qr-links {
  display: flex;
  flex-direction: column;
  gap: 8px;
  flex: 1 1 240px;
  min-width: 0;
}
.nc-qr-meta {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
  flex: 1 1 auto;
}
.nc-inline-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.nc-muted {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
