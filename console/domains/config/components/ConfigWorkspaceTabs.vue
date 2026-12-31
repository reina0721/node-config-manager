<script setup lang="ts">
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { useConsoleI18n } from '~/platform/i18n'
import { DkTabs, type DkTabItem } from '~/ui'

export type ConfigWorkspaceTab = 'web' | 'node' | 'presets'

const props = defineProps<{
  active: ConfigWorkspaceTab
}>()

const { t } = useConsoleI18n()
const router = useRouter()

const TAB_ROUTES: Record<ConfigWorkspaceTab, string> = {
  web: '/web/sites',
  node: '/config/node',
  presets: '/config/presets',
}

const items = computed<DkTabItem[]>(() => [
  { id: 'web', label: t('config.nav.webSites'), icon: 'globe' },
  { id: 'node', label: t('config.tabs.node'), icon: 'file-code' },
  { id: 'presets', label: t('config.tabs.presets'), icon: 'sparkles' },
])

function onSelect(id: string) {
  const next = id as ConfigWorkspaceTab
  if (next === props.active) return
  const target = TAB_ROUTES[next]
  if (target) {
    void router.push(target)
  }
}
</script>

<template>
  <nav class="nc-workspace-tabs" :aria-label="t('config.nav.workspace')">
    <DkTabs
      :model-value="active"
      :items="items"
      :label="t('config.nav.workspace')"
      @update:model-value="onSelect"
    />
  </nav>
</template>

<style scoped>
.nc-workspace-tabs {
  margin-bottom: 12px;
}
</style>
