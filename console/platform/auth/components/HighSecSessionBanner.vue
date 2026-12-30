<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import { DkBadge, DkBanner, DkButton } from '~/ui'
import { onBeforeUnmount } from 'vue'
import { useAuth } from '../composables/useAuth.ts'

defineProps<{
  description?: string
}>()

const emit = defineEmits<{
  locked: []
  elevated: []
}>()

const auth = useAuth()
const { t } = useConsoleI18n()

const offLock = auth.onStepUpLocked(() => emit('locked'))
onBeforeUnmount(() => offLock())

async function onUnlock() {
  const ticket = await auth.promptStepUpUnlock()
  if (ticket) {
    emit('elevated')
  }
}

function onLock() {
  void auth.lockStepUp()
}
</script>

<template>
  <DkBanner
    v-if="!auth.sudoModeOff.value"
    :tone="auth.stepUpUnlocked.value ? 'warning' : 'info'"
    :title="auth.stepUpUnlocked.value ? t('auth.highSec.activeTitle') : t('auth.highSec.lockedTitle')"
    :description="description || (auth.stepUpUnlocked.value ? t('auth.highSec.activeDesc') : t('auth.highSec.lockedDesc'))"
  >
    <template #actions>
      <DkBadge
        v-if="auth.stepUpUnlocked.value"
        tone="warning"
        size="sm"
        class="dk-tabular"
      >
        {{ t('auth.stepUpActive', { seconds: auth.stepUpRemainingSeconds.value }) }}
      </DkBadge>
      <DkButton
        v-if="auth.stepUpUnlocked.value"
        variant="tonal"
        size="sm"
        icon="lock"
        @click="onLock"
      >
        {{ t('auth.highSec.lockNow') }}
      </DkButton>
      <DkButton
        v-else
        variant="filled"
        size="sm"
        icon="shield-check"
        @click="onUnlock"
      >
        {{ t('auth.unlockSubmit') }}
      </DkButton>
    </template>
  </DkBanner>
</template>
