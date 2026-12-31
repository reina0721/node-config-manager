<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import { DkBanner, DkButton, DkWorkPage } from '~/ui'
import { onMounted } from 'vue'
import { useRouter } from 'vue-router'

const { t } = useConsoleI18n()
const router = useRouter()

onMounted(() => {
  void router.replace('/web/sites?tab=tls')
})
</script>

<template>
  <DkWorkPage :title="t('traffic.dns.title')" :description="t('traffic.dns.description')">
    <DkBanner
      tone="info"
      :title="t('traffic.dns.redirectTitle')"
      :description="t('traffic.dns.redirectDesc')"
    >
      <template #actions>
        <DkButton variant="filled" size="sm" icon="globe" @click="router.replace('/web/sites?tab=tls')">
          {{ t('traffic.dns.goToSitesTls') }}
        </DkButton>
      </template>
    </DkBanner>
  </DkWorkPage>
</template>
