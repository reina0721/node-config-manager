<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { DkBanner, DkButton, DkDialog, DkField } from '~/ui'
import { ref } from 'vue'
import { isTotpRequiredError, useAuth } from '../composables/useAuth.ts'

const auth = useAuth()
const { t } = useConsoleI18n()
const username = ref('admin')
const password = ref('')
const totpRequired = ref(false)
const totpCode = ref('')
const busy = ref(false)

async function submit() {
  if (!username.value.trim() || !password.value) return
  if (totpRequired.value && !totpCode.value.trim()) return
  busy.value = true
  try {
    await auth.login({
      username: username.value.trim(),
      password: password.value,
      ...(totpRequired.value ? { totp_code: totpCode.value.trim() } : {}),
    })
    password.value = ''
    totpCode.value = ''
    totpRequired.value = false
  } catch (err) {
    if (isTotpRequiredError(err)) {
      totpRequired.value = true
      totpCode.value = ''
      return
    }
    reportApiErrorToast(err, totpRequired.value ? t('auth.totpInvalid') : t('auth.loginFailed'))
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
    @update:open="open => { auth.reauthModalOpen.value = open; if (!open) { totpRequired = false; totpCode = '' } }"
  >
    <form class="nc-auth-form" @submit.prevent="submit">
      <template v-if="!totpRequired">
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
      </template>
      <template v-else>
        <DkBanner
          tone="info"
          :title="t('auth.totpStepTitle')"
          :description="t('auth.totpStepDesc')"
        />
        <DkField
          v-model="totpCode"
          :label="t('auth.totpCodeLabel')"
          :placeholder="t('auth.totpCodePlaceholder')"
          :supporting-text="t('auth.totpCodeHint')"
          autocomplete="one-time-code"
          @enter="submit"
        />
      </template>
      <div class="nc-auth-form__actions">
        <DkButton
          v-if="totpRequired"
          variant="tonal"
          type="button"
          :disabled="busy"
          @click="totpRequired = false; totpCode = ''"
        >
          {{ t('auth.totpBack') }}
        </DkButton>
        <DkButton variant="filled" type="submit" :loading="busy">
          {{ totpRequired ? t('auth.totpVerify') : t('auth.signIn') }}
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
