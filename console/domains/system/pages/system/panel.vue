<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkField,
  DkKeyValue,
  DkSettingGroup,
  DkSettingRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { ref } from 'vue'
import { changeAdminPassword, fetchPanelStatus } from '../../api/systemApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()

const query = useQuery({
  queryKey: ['nodectl', 'panel'],
  queryFn: fetchPanelStatus,
})

const username = ref('admin')
const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const busy = ref(false)

async function onChangePassword() {
  if (newPassword.value.length < 8) {
    toast.warning(t('system.panel.passwordTooShort'))
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    toast.warning(t('system.panel.passwordMismatch'))
    return
  }
  busy.value = true
  try {
    await changeAdminPassword({
      username: username.value.trim() || 'admin',
      current_password: currentPassword.value,
      new_password: newPassword.value,
    })
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    toast.success(t('system.panel.passwordUpdated'))
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('system.panel.title')" :description="t('system.panel.description')">
    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkSettingGroup v-if="query.data.value" icon="shield-check" :title="t('system.panel.policyTitle')">
        <template #badge>
          <DkBadge :tone="query.data.value.subscription_enabled ? 'success' : 'neutral'" size="sm">
            /nodes/ {{ query.data.value.subscription_enabled ? 'ON' : 'OFF' }}
          </DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'admin', label: t('system.panel.adminAccount'), value: query.data.value.administrator_configured ? t('system.common.configured') : t('system.common.notConfigured') },
            { key: 'lifetime', label: t('system.panel.sessionLifetime'), value: `${query.data.value.session_lifetime}s` },
            { key: 'idle', label: t('system.panel.idleTimeout'), value: `${query.data.value.session_idle_timeout}s` },
            { key: 'browser', label: t('system.panel.browserTtl'), value: `${query.data.value.browser_ttl}s` },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        icon="key"
        :title="t('system.panel.passwordTitle')"
        :description="t('system.panel.passwordDesc')"
      >
        <DkSettingRow :title="t('system.panel.usernameLabel')">
          <DkField v-model="username" autocomplete="username" />
        </DkSettingRow>
        <DkSettingRow :title="t('system.panel.currentPasswordLabel')">
          <DkField
            v-model="currentPassword"
            type="password"
            :placeholder="t('system.panel.currentPasswordPlaceholder')"
            autocomplete="current-password"
          />
        </DkSettingRow>
        <DkSettingRow :title="t('system.panel.newPasswordLabel')">
          <DkField
            v-model="newPassword"
            type="password"
            :placeholder="t('system.panel.newPasswordPlaceholder')"
            autocomplete="new-password"
          />
        </DkSettingRow>
        <DkSettingRow :title="t('system.panel.confirmPasswordLabel')">
          <DkField
            v-model="confirmPassword"
            type="password"
            :placeholder="t('system.panel.confirmPasswordPlaceholder')"
            autocomplete="new-password"
          />
        </DkSettingRow>
        <div class="nc-actions">
          <DkButton variant="filled" :loading="busy" @click="onChangePassword">
            {{ t('system.panel.savePasswordAction') }}
          </DkButton>
        </div>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 12px;
}
</style>
