<script setup lang="ts">
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { useConsoleI18n } from '~/platform/i18n'
import { DkTabs, type DkTabItem } from '~/ui'

export type TrafficWorkspaceTab = 'routing' | 'egress' | 'dns'

const props = defineProps<{
  active: TrafficWorkspaceTab
}>()

const { t } = useConsoleI18n()
const router = useRouter()

const TAB_ROUTES: Record<TrafficWorkspaceTab, string> = {
  routing: '/traffic/routing',
  egress: '/traffic/egress',
  dns: '/traffic/dns',
}

const items = computed<DkTabItem[]>(() => [
  { id: 'routing', label: t('traffic.tabs.routing'), icon: 'git-branch' },
  { id: 'egress', label: t('traffic.tabs.egress'), icon: 'shield' },
  { id: 'dns', label: t('traffic.tabs.dns'), icon: 'radar' },
])

function onSelect(id: string) {
  const target = TAB_ROUTES[id as TrafficWorkspaceTab]
  if (target && id !== props.active) {
    void router.push(target)
  }
}
</script>

<template>
  <nav class="nc-workspace-tabs" :aria-label="t('traffic.nav.workspace')">
    <DkTabs
      :model-value="active"
      :items="items"
      :label="t('traffic.nav.workspace')"
      @update:model-value="onSelect"
    />
  </nav>
</template>

<style scoped>
.nc-workspace-tabs {
  margin-bottom: 12px;
}
</style>
