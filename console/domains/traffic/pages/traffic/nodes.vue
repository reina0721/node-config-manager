<script setup lang="ts">
import { onMounted } from 'vue'
import { useRouter } from 'vue-router'
import { useConsoleI18n } from '~/platform/i18n'
import { DkButton, DkEmptyState, DkWorkPage } from '~/ui'

const { t } = useConsoleI18n()
const router = useRouter()

onMounted(() => {
  void router.replace('/access/inbounds')
})
</script>

<template>
  <DkWorkPage :title="t('traffic.nodes.redirectTitle')" :description="t('traffic.nodes.redirectDesc')">
    <DkEmptyState
      icon="arrow-right"
      :title="t('traffic.nodes.redirectTitle')"
      :description="t('traffic.nodes.redirectDesc')"
    >
      <template #actions>
        <DkButton variant="filled" icon="arrow-right" @click="router.replace('/access/inbounds')">
          {{ t('traffic.nodes.goToInbounds') }}
        </DkButton>
        <DkButton variant="tonal" icon="git-branch" @click="router.replace('/traffic/routing')">
          {{ t('traffic.nav.workspace') }}
        </DkButton>
      </template>
    </DkEmptyState>
  </DkWorkPage>
</template>
