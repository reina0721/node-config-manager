<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { DkButton, DkDialog, DkField } from '~/ui'
import { ref } from 'vue'
import { useAuth } from '../composables/useAuth.ts'

const auth = useAuth()
const { t } = useConsoleI18n()
const username = ref('admin')
const password = ref('')
const busy = ref(false)

async function submit() {
  if (!username.value.trim() || !password.value) return
  busy.value = true
  try {
    await auth.login({ username: username.value.trim(), password: password.value })
    password.value = ''
  } catch (err) {
    reportApiErrorToast(err, t('auth.loginFailed'))
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkDialog
    :open="auth.reauthModalOpen.value"
    :title="t('auth.reauthTitle')"
    :description="t('auth.reauthDescription')"
    tier="security"
    @update:open="open => { auth.reauthModalOpen.value = open }"
  >
    <form class="nc-auth-form" @submit.prevent="submit">
      <DkField
        v-model="username"
        :label="t('auth.username')"
        :placeholder="t('auth.usernamePlaceholder')"
        autocomplete="username"
      />
      <DkField
        v-model="password"
        type="password"
        :label="t('auth.password')"
        :placeholder="t('auth.passwordPlaceholder')"
        autocomplete="current-password"
        @enter="submit"
      />
      <div class="nc-auth-form__actions">
        <DkButton variant="filled" type="submit" :loading="busy">
          {{ t('auth.signIn') }}
        </DkButton>
      </div>
    </form>
  </DkDialog>
</template>

<style scoped>
.nc-auth-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.nc-auth-form__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
