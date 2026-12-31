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
  DkSegmentedControl,
  DkSelect,
  DkSpinner,
  DkTrafficPill,
  useToast,
  type DkSegmentOption,
  type DkSelectOption,
} from '~/ui'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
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

const isDirectAccount = computed(() => (props.account?.auth_mode ?? 'direct') === 'direct')
const activeDevices = computed(() => props.devices.filter(d => d.active))
const selectedDeviceId = ref('')
const loading = ref(false)
const linksData = ref<DeviceLinksResponse['data'] | null>(null)
const shareLinks = ref<ShareLinksResponse | null>(null)

type QrFormatKey = 'auto' | 'mihomo' | 'singbox' | 'xray' | 'base64' | 'html'
const qrFormat = ref<QrFormatKey>('auto')

const deviceOptions = computed<DkSelectOption[]>(() =>
  activeDevices.value.map(d => ({
    value: d.id,
    label: `${d.label || d.id.slice(0, 8)} (${d.id.slice(0, 8)})`,
  })),
)

const subscriptionEntries = computed<Array<{ key: QrFormatKey; label: string; url: string }>>(() => {
  const data = linksData.value
  if (!data) return []
  const items: Array<{ key: QrFormatKey; label: string; url: string }> = []
  if (data.url) items.push({ key: 'auto', label: t('access.clients.subFormatAuto'), url: data.url })
  if (data.mihomo_weighted_url) items.push({ key: 'mihomo', label: t('access.clients.subFormatMihomo'), url: data.mihomo_weighted_url })
  if (data.singbox_url) items.push({ key: 'singbox', label: t('access.clients.subFormatSingbox'), url: data.singbox_url })
  if (data.xray_url) items.push({ key: 'xray', label: t('access.clients.subFormatXray'), url: data.xray_url })
  if (data.base64_url) items.push({ key: 'base64', label: t('access.clients.subFormatBase64'), url: data.base64_url })
  if (data.html_url) items.push({ key: 'html', label: t('access.clients.subFormatHtml'), url: data.html_url })
  return items
})

const qrFormatOptions = computed<DkSegmentOption[]>(() =>
  subscriptionEntries.value.map(entry => ({
    value: entry.key,
    label: entry.label,
  })),
)

const activeQrUrl = computed(() => {
  const match = subscriptionEntries.value.find(e => e.key === qrFormat.value)
  return match?.url ?? subscriptionEntries.value[0]?.url ?? ''
})

let requestSeq = 0

onBeforeUnmount(() => {
  requestSeq += 1
})

async function loadLinks(targetId: string, deviceIdForShare?: string) {
  const seq = ++requestSeq
  if (!targetId || !props.open) {
    linksData.value = null
    shareLinks.value = null
    loading.value = false
    return
  }
  loading.value = true
  try {
    const shareReq = deviceIdForShare
      ? { device_id: deviceIdForShare, include_qr: false }
      : isDirectAccount.value && props.account?.id
        ? { device_id: props.account.id, include_qr: false }
        : {
            inbounds: props.account?.inbounds?.length ? [...props.account.inbounds] : undefined,
            group_id: props.account?.groups?.length === 1 ? props.account.groups[0] : undefined,
            include_qr: false,
          }
    const [devRes, shareRes] = await Promise.all([
      fetchDeviceLinks(targetId),
      fetchShareLinks(shareReq).catch(() => null),
    ])
    if (seq !== requestSeq || !props.open) return
    linksData.value = devRes.data
    shareLinks.value = shareRes
    qrFormat.value = devRes.data.url ? 'auto' : 'mihomo'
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
  () => [props.open, props.account?.id, isDirectAccount.value, activeDevices.value.map(d => d.id).join(',')] as const,
  ([isOpen, accountId, direct]) => {
    if (!isOpen || !props.account || !accountId) {
      requestSeq += 1
      selectedDeviceId.value = ''
      linksData.value = null
      shareLinks.value = null
      loading.value = false
      return
    }
    if (direct) {
      selectedDeviceId.value = ''
      void loadLinks(accountId, accountId)
      return
    }
    const firstActive = activeDevices.value[0]?.id ?? ''
    if (!selectedDeviceId.value || !activeDevices.value.some(d => d.id === selectedDeviceId.value)) {
      selectedDeviceId.value = firstActive
      return
    }
    void loadLinks(selectedDeviceId.value, selectedDeviceId.value)
  },
  { immediate: true },
)

watch(selectedDeviceId, (id) => {
  if (!props.open || isDirectAccount.value) return
  if (id) {
    void loadLinks(id, id)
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
            {
              key: 'mode',
              label: t('access.clients.editor.authModeLabel'),
              value: isDirectAccount
                ? t('access.clients.editor.authModeDirect')
                : `${t('access.clients.editor.authModeDeviceClaim')} (${account.device_count} / ${account.device_limit})`,
            },
            { key: 'groups', label: t('access.clients.detailGroupsLabel'), value: groupNames.length ? groupNames.join(', ') : t('access.common.all') },
          ]"
        />
        <div class="nc-client-modal__traffic-row">
          <div class="nc-inline-row">
            <DkBadge :tone="statusTone" size="sm">{{ statusLabel }}</DkBadge>
            <DkBadge :tone="isDirectAccount ? 'info' : 'neutral'" size="sm">
              {{ isDirectAccount ? t('access.clients.editor.authModeDirect') : t('access.clients.editor.authModeDeviceClaim') }}
            </DkBadge>
          </div>
          <DkTrafficPill
            :up-bytes="account.used_up_bytes ?? 0"
            :down-bytes="account.used_down_bytes ?? 0"
            :quota-bytes="account.quota_bytes ?? null"
            :online="(account.online_devices ?? 0) > 0"
          />
        </div>
      </div>

      <template v-if="isDirectAccount || activeDevices.length > 0">
        <DkSelect
          v-if="!isDirectAccount && deviceOptions.length > 1"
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
            <div class="nc-sub-qr-stack">
              <DkSegmentedControl
                v-if="qrFormatOptions.length > 1"
                :model-value="qrFormat"
                :options="qrFormatOptions"
                :label="t('access.clients.subQrLabel')"
                @update:model-value="v => { qrFormat = v as QrFormatKey }"
              />
              <div class="nc-sub-qr-row">
                <DkQrCode
                  v-if="activeQrUrl"
                  :value="activeQrUrl"
                  :size="132"
                  :label="t('access.clients.subQrLabel')"
                />
                <div class="nc-sub-qr-links">
                  <div
                    v-for="entry in subscriptionEntries"
                    :key="entry.key"
                    class="nc-sub-link-item"
                  >
                    <span class="nc-sub-link-label">{{ entry.label }}</span>
                    <DkCopyable :value="entry.url" mono />
                  </div>
                </div>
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
.nc-sub-qr-stack {
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.nc-sub-qr-row {
  display: flex;
  align-items: flex-start;
  gap: 14px;
  flex-wrap: wrap;
}
.nc-sub-qr-links {
  display: flex;
  flex-direction: column;
  gap: 8px;
  flex: 1 1 260px;
  min-width: 0;
}
.nc-sub-link-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.nc-sub-link-label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  color: var(--md-sys-color-on-surface-variant);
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
