<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import { DkTabs, type DkTabItem } from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'

export type SystemTabId = 'panel' | 'secrets' | 'xray' | 'openapi'

const props = defineProps<{
  active: SystemTabId
}>()

const router = useRouter()
const { t } = useConsoleI18n()

const TAB_ROUTES: Record<SystemTabId, string> = {
  panel: '/system/panel',
  secrets: '/system/secrets',
  xray: '/system/xray',
  openapi: '/system/openapi',
}

const tabs = computed<DkTabItem[]>(() => {
  const base: DkTabItem[] = [
    { id: 'panel', label: t('system.tabs.panel'), icon: 'shield-check' },
    { id: 'secrets', label: t('system.tabs.secrets'), icon: 'key' },
    { id: 'openapi', label: t('system.tabs.openapi'), icon: 'book-open' },
  ]
  if (props.active === 'xray') {
    base.splice(2, 0, { id: 'xray', label: t('system.tabs.xray'), icon: 'terminal' })
  }
  return base
})

function onSelect(nextId: string) {
  const target = TAB_ROUTES[nextId as SystemTabId]
  if (target && nextId !== props.active) {
    void router.push(target)
  }
}
</script>

<template>
  <DkTabs
    :model-value="active"
    :items="tabs"
    :label="t('system.nav.panel')"
    @update:model-value="onSelect"
  />
</template>
