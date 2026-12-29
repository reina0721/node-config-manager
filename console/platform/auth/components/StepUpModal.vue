<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import { DkButton, DkDialog, DkField } from '~/ui'
import { ref } from 'vue'
import { useAuth } from '../composables/useAuth.ts'

const auth = useAuth()
const { t } = useConsoleI18n()
const password = ref('')
const busy = ref(false)

async function submit() {
  if (!password.value) return
  busy.value = true
  try {
    await auth.unlock({ password: password.value })
    password.value = ''
  } catch (err) {
    reportApiErrorToast(err, t('auth.unlockFailed'))
  } finally {
    busy.value = false
  }
}

function cancel() {
  password.value = ''
  auth.resolveStepUpPrompt(null)
}
</script>

<template>
  <DkDialog
    :open="auth.stepUpModalOpen.value"
    :title="t('auth.stepUpTitle')"
    :description="t('auth.stepUpDescription')"
    tier="security"
    @update:open="open => { if (!open) cancel() }"
  >
    <form class="nc-auth-form" @submit.prevent="submit">
      <DkField
        v-model="password"
        type="password"
        :label="t('auth.password')"
        :placeholder="t('auth.passwordPlaceholder')"
        autocomplete="current-password"
        @enter="submit"
      />
      <div class="nc-auth-form__actions">
        <DkButton variant="tonal" @click="cancel">
          {{ t('auth.cancel') }}
        </DkButton>
        <DkButton variant="filled" type="submit" :loading="busy">
          {{ t('auth.unlockSubmit') }}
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
