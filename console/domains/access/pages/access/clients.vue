<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkConfirmDangerDialog,
  DkCopyable,
  DkDialog,
  DkEmptyState,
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
  fetchDeviceLinks,
  fetchDeviceProfile,
  fetchProxyAccess,
  runProxyAccessAction,
  type DeviceLinksResponse,
  type ProxyAccountSummary,
  type ProxyDeviceSummary,
} from '../../api/accessApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()

const query = useScopedQuery({
  queryKey: ['nodectl', 'proxy-access'],
  queryFn: fetchProxyAccess,
})

const payload = computed(() => query.data.value?.data)
const accounts = computed<ProxyAccountSummary[]>(() => payload.value?.accounts ?? [])
const devices = computed<ProxyDeviceSummary[]>(() => payload.value?.devices ?? [])

const busy = ref(false)
const createAccountOpen = ref(false)
const newUsername = ref('')
const newPassword = ref('')
const newDeviceLimit = ref('2')

const deviceDialogAccount = ref<ProxyAccountSummary | null>(null)
const newDeviceLabel = ref('')

const linksDialogData = ref<DeviceLinksResponse['data'] | null>(null)
const deleteAccountTarget = ref<ProxyAccountSummary | null>(null)
const revokeDeviceTarget = ref<ProxyDeviceSummary | null>(null)

async function refresh() {
  await queryClient.invalidateQueries({ queryKey: ['nodectl', 'proxy-access'] })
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
      },
    })
    createAccountOpen.value = false
    newUsername.value = ''
    newPassword.value = ''
    newDeviceLimit.value = '2'
    toast.success(t('access.clients.accountCreatedToast'))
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
  try {
    const res = await fetchDeviceLinks(deviceId)
    linksDialogData.value = res.data
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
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
      <DkButton variant="filled" icon="user-plus" @click="createAccountOpen = true">
        {{ t('access.clients.createAccountAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="power" :loading="busy" @click="toggleGateway">
        {{ payload?.enabled ? t('access.clients.disableAction') : t('access.clients.enableAction') }}
      </DkButton>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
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
              <DkBadge :tone="acct.disabled ? 'warning' : 'success'" size="sm">
                {{ acct.disabled ? t('access.common.disabled') : t('access.common.enabled') }}
              </DkBadge>
              <DkButton variant="tonal" size="sm" icon="plus" @click="deviceDialogAccount = acct">
                {{ t('access.clients.addDeviceAction') }}
              </DkButton>
              <DkButton variant="text" size="sm" icon="trash-2" @click="deleteAccountTarget = acct">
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

      <DkSettingGroup v-if="devices.length" icon="smartphone" :title="t('access.clients.devicesListTitle')">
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
                icon="ban"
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
      </div>
      <template #footer>
        <DkButton variant="text" @click="createAccountOpen = false">{{ t('access.clients.cancelAction') }}</DkButton>
        <DkButton variant="filled" :loading="busy" @click="onCreateAccount">
          {{ t('access.clients.createAccountAction') }}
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
      @update:open="v => { if (!v) linksDialogData = null }"
    >
      <div v-if="linksDialogData" class="nc-dialog-form">
        <DkCopyable :value="linksDialogData.mihomo_weighted_url" mono />
        <DkCopyable :value="linksDialogData.xray_url" mono />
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
  gap: 10px;
}
</style>
