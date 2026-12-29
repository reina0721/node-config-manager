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
    toast.warning('新密码至少需要 8 位')
    return
  }
  if (newPassword.value !== confirmPassword.value) {
    toast.warning('两次输入的新密码不一致')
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
    toast.success('管理员密码已更新，旧会话已自动失效')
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
      <DkSettingGroup v-if="query.data.value" icon="shield-check" title="控制台会话与安全策略">
        <template #badge>
          <DkBadge :tone="query.data.value.subscription_enabled ? 'success' : 'neutral'" size="sm">
            /nodes/ {{ query.data.value.subscription_enabled ? 'ON' : 'OFF' }}
          </DkBadge>
        </template>
        <DkKeyValue
          :items="[
            { key: 'admin', label: '管理员账号', value: query.data.value.administrator_configured ? '已配置' : '未配置' },
            { key: 'lifetime', label: t('system.panel.sessionLifetime'), value: `${query.data.value.session_lifetime}s` },
            { key: 'idle', label: t('system.panel.idleTimeout'), value: `${query.data.value.session_idle_timeout}s` },
            { key: 'browser', label: t('system.panel.browserTtl'), value: `${query.data.value.browser_ttl}s` },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup icon="key" title="修改管理员账号与密码" description="密码采用 PBKDF2-HMAC-SHA256 哈希保存，修改后自动吊销其他设备会话">
        <DkSettingRow title="管理员用户名">
          <DkField v-model="username" autocomplete="username" />
        </DkSettingRow>
        <DkSettingRow title="当前密码">
          <DkField v-model="currentPassword" type="password" placeholder="输入当前管理员密码" autocomplete="current-password" />
        </DkSettingRow>
        <DkSettingRow title="新密码（至少 8 位）">
          <DkField v-model="newPassword" type="password" placeholder="输入新密码" autocomplete="new-password" />
        </DkSettingRow>
        <DkSettingRow title="确认新密码">
          <DkField v-model="confirmPassword" type="password" placeholder="再次输入新密码" autocomplete="new-password" />
        </DkSettingRow>
        <div class="nc-actions">
          <DkButton variant="filled" :loading="busy" @click="onChangePassword">
            保存新密码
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
