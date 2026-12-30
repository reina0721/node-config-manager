<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkCheckbox,
  DkConfirmDangerDialog,
  DkCopyable,
  DkDialog,
  DkEmptyState,
  DkField,
  DkKeyValue,
  DkSection,
  DkSettingGroup,
  DkSettingRow,
  DkSpinner,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import {
  fetchDeviceLinks,
  fetchDeviceProfile,
  fetchProxyAccess,
  fetchShareLinks,
  runProxyAccessAction,
  type DeviceLinksResponse,
  type ProxyAccountSummary,
  type ProxyDeviceSummary,
  type ShareLinksResponse,
} from '../../api/accessApi.ts'
import { useCatalogueOverviewQuery } from '../../composables/useAccessCatalogue.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()

const query = useScopedQuery({
  queryKey: ['nodectl', 'proxy-access'],
  queryFn: fetchProxyAccess,
})

const catalogueQuery = useCatalogueOverviewQuery()

const payload = computed(() => query.data.value?.data)
const accounts = computed<ProxyAccountSummary[]>(() => payload.value?.accounts ?? [])
const devices = computed<ProxyDeviceSummary[]>(() => payload.value?.devices ?? [])
const availableGroups = computed(() =>
  Object.entries(catalogueQuery.data.value?.catalogue.groups ?? {}).map(([id, group]) => ({ id, group })),
)

const busy = ref(false)
const createAccountOpen = ref(false)
const newUsername = ref('')
const newPassword = ref('')
const newDeviceLimit = ref('2')
const newAccountGroups = ref<string[]>([])

const editGroupsAccount = ref<ProxyAccountSummary | null>(null)
const editAccountGroups = ref<string[]>([])

const deviceDialogAccount = ref<ProxyAccountSummary | null>(null)
const newDeviceLabel = ref('')

const linksDialogData = ref<DeviceLinksResponse['data'] | null>(null)
const deviceShareLinks = ref<ShareLinksResponse | null>(null)
const deviceShareLoading = ref(false)

const deleteAccountTarget = ref<ProxyAccountSummary | null>(null)
const revokeDeviceTarget = ref<ProxyDeviceSummary | null>(null)

async function refresh() {
  await queryClient.invalidateQueries({ queryKey: ['nodectl', 'proxy-access'] })
}

function toggleGroupSelection(list: string[], id: string, checked: boolean): string[] {
  if (checked) {
    return list.includes(id) ? list : [...list, id]
  }
  return list.filter(x => x !== id)
}

function openEditGroups(acct: ProxyAccountSummary) {
  editGroupsAccount.value = acct
  editAccountGroups.value = [...(acct.groups ?? [])]
}

async function toggleGateway() {
  if (!payload.value) return
  busy.value = true
  try {
    const nextAction = payload.value.enabled ? 'disable' : 'enable'
    await runProxyAccessAction({ action: nextAction, payload: {} })
    toast.success(t('access.clients.gatewayToggledToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onCreateAccount() {
  if (!newUsername.value.trim() || newPassword.value.length < 6) return
  busy.value = true
  try {
    await runProxyAccessAction({
      action: 'create_account',
      payload: {
        username: newUsername.value.trim(),
        password: newPassword.value,
        device_limit: Number.parseInt(newDeviceLimit.value, 10) || 2,
        groups: [...newAccountGroups.value],
      },
    })
    createAccountOpen.value = false
    newUsername.value = ''
    newPassword.value = ''
    newDeviceLimit.value = '2'
    newAccountGroups.value = []
    toast.success(t('access.clients.accountCreatedToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onSaveAccountGroups() {
  if (!editGroupsAccount.value) return
  busy.value = true
  try {
    await runProxyAccessAction({
      action: 'update_account',
      payload: {
        id: editGroupsAccount.value.id,
        groups: [...editAccountGroups.value],
      },
    })
    editGroupsAccount.value = null
    toast.success(t('access.clients.accountGroupsUpdatedToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onRegisterDevice() {
  if (!deviceDialogAccount.value) return
  busy.value = true
  try {
    await runProxyAccessAction({
      action: 'register_device',
      payload: {
        account_id: deviceDialogAccount.value.id,
        label: newDeviceLabel.value.trim(),
      },
    })
    deviceDialogAccount.value = null
    newDeviceLabel.value = ''
    toast.success(t('access.clients.deviceRegisteredToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onShowDeviceLinks(deviceId: string) {
  busy.value = true
  deviceShareLinks.value = null
  deviceShareLoading.value = true
  try {
    const res = await fetchDeviceLinks(deviceId)
    linksDialogData.value = res.data
    try {
      deviceShareLinks.value = await fetchShareLinks({
        device_id: deviceId,
        include_qr: true,
      })
    } catch {
      deviceShareLinks.value = null
    }
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
    deviceShareLoading.value = false
  }
}

async function copyDeviceBundle() {
  const bundle = deviceShareLinks.value?.bundle_base64
  if (!bundle) return
  try {
    await navigator.clipboard.writeText(bundle)
    toast.success(t('access.shareLinks.bundleCopiedToast', { count: deviceShareLinks.value?.links.length ?? 0 }))
  } catch (err) {
    reportApiErrorToast(err)
  }
}

function qrDataUrl(svg: string): string {
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`
}

async function onDownloadDeviceProfile(deviceId: string, format: 'mihomo-weighted' | 'xray') {
  busy.value = true
  try {
    const res = await fetchDeviceProfile(deviceId, format)
    const blob = new Blob([res.data.content], { type: res.data.content_type })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = res.data.filename
    a.click()
    URL.revokeObjectURL(url)
    toast.success(t('access.export.exportedToast', { filename: res.data.filename }))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmDeleteAccount() {
  if (!deleteAccountTarget.value) return
  busy.value = true
  try {
    await runProxyAccessAction({
      action: 'delete_account',
      payload: { id: deleteAccountTarget.value.id },
    })
    deleteAccountTarget.value = null
    toast.success(t('access.clients.accountDeletedToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}

async function onConfirmRevokeDevice() {
  if (!revokeDeviceTarget.value) return
  busy.value = true
  try {
    await runProxyAccessAction({
      action: 'revoke_device',
      payload: { device_id: revokeDeviceTarget.value.id },
    })
    revokeDeviceTarget.value = null
    toast.success(t('access.clients.deviceRevokedToast'))
    await refresh()
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('access.clients.title')" :description="t('access.clients.description')">
    <template #actions>
      <DkButton variant="filled" icon="plus" @click="createAccountOpen = true">
        {{ t('access.clients.createAccountAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="zap" :loading="busy" @click="toggleGateway">
        {{ payload?.enabled ? t('access.clients.disableAction') : t('access.clients.enableAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('access.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup
        icon="users"
        :title="t('access.clients.gatewayTitle')"
        :description="t('access.clients.gatewayDesc')"
      >
        <template #badge>
          <DkBadge :tone="payload?.enabled ? 'success' : 'neutral'" size="sm">
            {{ payload?.enabled ? t('access.common.enabled') : t('access.common.disabled') }}
          </DkBadge>
        </template>
        <DkKeyValue
          :columns="2"
          :items="[
            { key: 'enabled', label: t('access.clients.gatewayStatus'), value: payload?.enabled ? t('access.clients.gatewayRunning') : t('access.clients.gatewayStopped') },
            { key: 'ttl', label: t('access.clients.ttlLabel'), value: `${payload?.ttl_seconds ?? 604800}s`, mono: true },
            { key: 'users', label: t('access.clients.usersCountLabel'), value: String(accounts.length), tabular: true },
            { key: 'sessions', label: t('access.clients.sessionsCountLabel'), value: String(payload?.active_session_count ?? 0), tabular: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="user-check" :title="t('access.clients.usersListTitle')">
        <div v-if="accounts.length" class="nc-list">
          <DkTonalRow
            v-for="acct in accounts"
            :key="acct.id"
            :label="acct.username"
            :description="t('access.clients.accountMeta', { devices: acct.device_count, limit: acct.device_limit, sessions: acct.active_sessions })"
          >
            <div class="nc-row-actions">
              <DkBadge
                v-for="gid in (acct.groups ?? [])"
                :key="gid"
                tone="info"
                size="sm"
              >
                {{ catalogueQuery.data.value?.catalogue.groups[gid]?.name ?? gid.slice(0, 8) }}
              </DkBadge>
              <DkBadge :tone="acct.disabled ? 'warning' : 'success'" size="sm">
                {{ acct.disabled ? t('access.common.disabled') : t('access.common.enabled') }}
              </DkBadge>
              <DkButton variant="tonal" size="sm" icon="layers" @click="openEditGroups(acct)">
                {{ t('access.clients.editGroupsAction') }}
              </DkButton>
              <DkButton variant="tonal" size="sm" icon="plus" @click="deviceDialogAccount = acct">
                {{ t('access.clients.addDeviceAction') }}
              </DkButton>
              <DkButton variant="text" size="sm" icon="trash" @click="deleteAccountTarget = acct">
                {{ t('access.clients.deleteAction') }}
              </DkButton>
            </div>
          </DkTonalRow>
        </div>
        <DkEmptyState
          v-else
          icon="users"
          :title="t('access.clients.emptyTitle')"
          :description="t('access.clients.emptyDesc')"
        />
      </DkSettingGroup>

      <DkSettingGroup v-if="devices.length" icon="monitor" :title="t('access.clients.devicesListTitle')">
        <div class="nc-list">
          <DkTonalRow
            v-for="dev in devices"
            :key="dev.id"
            :label="dev.label || dev.id"
            :description="dev.id"
          >
            <div class="nc-row-actions">
              <DkBadge :tone="dev.active ? 'info' : 'danger'" size="sm">
                {{ dev.active ? t('access.clients.deviceActive') : t('access.clients.deviceRevoked') }}
              </DkBadge>
              <DkButton
                v-if="dev.active"
                variant="tonal"
                size="sm"
                icon="link"
                @click="onShowDeviceLinks(dev.id)"
              >
                {{ t('access.clients.linksAction') }}
              </DkButton>
              <DkButton
                v-if="dev.active"
                variant="tonal"
                size="sm"
                icon="download"
                @click="onDownloadDeviceProfile(dev.id, 'mihomo-weighted')"
              >
                Mihomo
              </DkButton>
              <DkButton
                v-if="dev.active"
                variant="text"
                size="sm"
                icon="x"
                @click="revokeDeviceTarget = dev"
              >
                {{ t('access.clients.revokeAction') }}
              </DkButton>
            </div>
          </DkTonalRow>
        </div>
      </DkSettingGroup>
    </DkAsyncBoundary>

    <DkDialog
      :open="createAccountOpen"
      :title="t('access.clients.createAccountTitle')"
      @update:open="v => { createAccountOpen = v }"
    >
      <div class="nc-dialog-form">
        <DkSettingRow :title="t('access.clients.usernameLabel')">
          <DkField v-model="newUsername" placeholder="alice" />
        </DkSettingRow>
        <DkSettingRow :title="t('access.clients.passwordLabel')">
          <DkField v-model="newPassword" type="password" placeholder="min 6 chars" />
        </DkSettingRow>
        <DkSettingRow :title="t('access.clients.deviceLimitLabel')">
          <DkField v-model="newDeviceLimit" type="number" />
        </DkSettingRow>
        <DkSection :title="t('access.clients.groupsLabel')">
          <div v-if="availableGroups.length" class="nc-group-checks">
            <DkCheckbox
              v-for="entry in availableGroups"
              :key="entry.id"
              :model-value="newAccountGroups.includes(entry.id)"
              :label="entry.group.name"
              @update:model-value="checked => { newAccountGroups = toggleGroupSelection(newAccountGroups, entry.id, checked) }"
            />
          </div>
          <p v-else class="nc-muted">{{ t('access.clients.groupsEmptyHint') }}</p>
        </DkSection>
      </div>
      <template #footer>
        <DkButton variant="text" @click="createAccountOpen = false">{{ t('access.clients.cancelAction') }}</DkButton>
        <DkButton variant="filled" :loading="busy" @click="onCreateAccount">
          {{ t('access.clients.createAccountAction') }}
        </DkButton>
      </template>
    </DkDialog>

    <DkDialog
      :open="Boolean(editGroupsAccount)"
      :title="t('access.clients.editGroupsTitle', { username: editGroupsAccount?.username ?? '' })"
      @update:open="v => { if (!v) editGroupsAccount = null }"
    >
      <div class="nc-dialog-form">
        <div v-if="availableGroups.length" class="nc-group-checks">
          <DkCheckbox
            v-for="entry in availableGroups"
            :key="entry.id"
            :model-value="editAccountGroups.includes(entry.id)"
            :label="entry.group.name"
            @update:model-value="checked => { editAccountGroups = toggleGroupSelection(editAccountGroups, entry.id, checked) }"
          />
        </div>
        <p v-else class="nc-muted">{{ t('access.clients.groupsEmptyHint') }}</p>
      </div>
      <template #footer>
        <DkButton variant="text" @click="editGroupsAccount = null">{{ t('access.clients.cancelAction') }}</DkButton>
        <DkButton variant="filled" :loading="busy" @click="onSaveAccountGroups">
          {{ t('access.common.save') }}
        </DkButton>
      </template>
    </DkDialog>

    <DkDialog
      :open="Boolean(deviceDialogAccount)"
      :title="t('access.clients.addDeviceTitle')"
      @update:open="v => { if (!v) deviceDialogAccount = null }"
    >
      <div class="nc-dialog-form">
        <DkSettingRow :title="t('access.clients.deviceLabelInput')">
          <DkField v-model="newDeviceLabel" placeholder="MacBook Pro" />
        </DkSettingRow>
      </div>
      <template #footer>
        <DkButton variant="text" @click="deviceDialogAccount = null">{{ t('access.clients.cancelAction') }}</DkButton>
        <DkButton variant="filled" :loading="busy" @click="onRegisterDevice">
          {{ t('access.clients.addDeviceAction') }}
        </DkButton>
      </template>
    </DkDialog>

    <DkDialog
      :open="Boolean(linksDialogData)"
      :title="t('access.clients.linksDialogTitle')"
      size="lg"
      @update:open="v => { if (!v) { linksDialogData = null; deviceShareLinks = null } }"
    >
      <div v-if="linksDialogData" class="nc-dialog-form">
        <DkSection :title="t('access.clients.subscriptionUrlsSection')">
          <DkCopyable :value="linksDialogData.mihomo_weighted_url" mono />
          <DkCopyable :value="linksDialogData.xray_url" mono />
        </DkSection>

        <DkSection :title="t('access.clients.directUriQrSection')">
          <div v-if="deviceShareLoading" class="nc-share-loading">
            <DkSpinner />
            <span class="nc-muted">{{ t('access.clients.directUriLoading') }}</span>
          </div>
          <template v-else-if="deviceShareLinks && deviceShareLinks.links.length > 0">
            <div class="nc-bundle-row">
              <DkBadge tone="info" size="sm">
                {{ t('access.shareLinks.linksCount', { count: deviceShareLinks.links.length }) }}
              </DkBadge>
              <DkButton variant="tonal" size="sm" icon="copy" @click="copyDeviceBundle">
                {{ t('access.shareLinks.copyBundleAction') }}
              </DkButton>
            </div>
            <div class="nc-qr-list">
              <div
                v-for="(item, idx) in deviceShareLinks.links"
                :key="`${item.remark}-${item.address}-${idx}`"
                class="nc-qr-card"
              >
                <img
                  v-if="item.qr_svg"
                  :src="qrDataUrl(item.qr_svg)"
                  :alt="t('access.shareLinks.qrAlt', { remark: item.remark })"
                  class="nc-qr-img"
                  width="128"
                  height="128"
                />
                <div class="nc-qr-meta">
                  <div class="nc-row-actions">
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
      </div>
    </DkDialog>

    <DkConfirmDangerDialog
      :open="Boolean(deleteAccountTarget)"
      :title="t('access.clients.deleteAccountTitle')"
      :description="t('access.clients.deleteAccountDesc', { username: deleteAccountTarget?.username ?? '' })"
      :confirm-keyword="deleteAccountTarget?.username ?? 'delete'"
      :require-reason="false"
      :confirm-label="t('access.clients.deleteAction')"
      :cancel-label="t('access.clients.cancelAction')"
      :loading="busy"
      @update:open="v => { if (!v) deleteAccountTarget = null }"
      @confirm="onConfirmDeleteAccount"
    />

    <DkConfirmDangerDialog
      :open="Boolean(revokeDeviceTarget)"
      :title="t('access.clients.revokeDeviceTitle')"
      :description="t('access.clients.revokeDeviceDesc', { label: revokeDeviceTarget?.label || revokeDeviceTarget?.id || '' })"
      :confirm-keyword="revokeDeviceTarget?.label || 'revoke'"
      :require-reason="false"
      :confirm-label="t('access.clients.revokeAction')"
      :cancel-label="t('access.clients.cancelAction')"
      :loading="busy"
      @update:open="v => { if (!v) revokeDeviceTarget = null }"
      @confirm="onConfirmRevokeDevice"
    />
  </DkWorkPage>
</template>

<style scoped>
.nc-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-row-actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.nc-dialog-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-group-checks {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.nc-muted {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-share-loading {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 0;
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
  max-height: 45vh;
  overflow-y: auto;
}
.nc-qr-card {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
  flex-wrap: wrap;
}
.nc-qr-img {
  width: 128px;
  height: 128px;
  border-radius: var(--dk-radius-sm);
  background: #ffffff;
  padding: 4px;
  flex-shrink: 0;
}
.nc-qr-meta {
  display: flex;
  flex-direction: column;
  gap: 6px;
  flex: 1 1 220px;
  min-width: 0;
}
</style>
