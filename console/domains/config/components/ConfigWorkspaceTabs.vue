<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useConsoleI18n } from '~/platform/i18n'
import { DkTabs, type DkTabItem } from '~/ui'

export type ConfigWorkspaceTab = 'web' | 'node' | 'presets'

const props = defineProps<{
  active: ConfigWorkspaceTab
}>()

const emit = defineEmits<{
  select: [tab: ConfigWorkspaceTab]
}>()

const { t } = useConsoleI18n()
const router = useRouter()
const route = useRoute()

const items = computed<DkTabItem[]>(() => [
  { id: 'web', label: t('config.tabs.web'), icon: 'globe' },
  { id: 'node', label: t('config.tabs.node'), icon: 'file-code' },
  { id: 'presets', label: t('config.tabs.presets'), icon: 'sparkles' },
])

function onSelect(id: string) {
  const next = id as ConfigWorkspaceTab
  if (next === props.active) return
  emit('select', next)
  if (next === 'presets') {
    void router.push('/config/presets')
    return
  }
  const targetView = next === 'web' ? 'web' : 'editor'
  if (route.path !== '/config/node') {
    void router.push({ path: '/config/node', query: { view: targetView } })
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
