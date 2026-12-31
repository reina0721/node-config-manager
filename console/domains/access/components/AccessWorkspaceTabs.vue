<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import { DkTabs, type DkTabItem } from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'

const props = defineProps<{
  workspace: 'network' | 'clients'
  activeTab: string
  inboundsCount?: number
  hostsCount?: number
  clientsCount?: number
  groupsCount?: number
}>()

const { t } = useConsoleI18n()
const router = useRouter()

const ROUTE_MAP: Record<string, string> = {
  inbounds: '/access/inbounds',
  hosts: '/access/hosts',
  clients: '/access/clients',
  groups: '/access/groups',
  share: '/access/share',
  export: '/access/clients-export',
}

const items = computed<DkTabItem[]>(() => {
  if (props.workspace === 'network') {
    return [
      {
        id: 'inbounds',
        label: t('access.tabs.inbounds'),
        icon: 'cable',
        badge: props.inboundsCount,
      },
      {
        id: 'hosts',
        label: t('access.tabs.hosts'),
        icon: 'globe',
        badge: props.hostsCount,
      },
    ]
  }
  return [
    {
      id: 'clients',
      label: t('access.tabs.clients'),
      icon: 'users',
      badge: props.clientsCount,
    },
    {
      id: 'groups',
      label: t('access.tabs.groups'),
      icon: 'layers',
      badge: props.groupsCount,
    },
    {
      id: 'share',
      label: t('access.tabs.share'),
      icon: 'share-2',
    },
    {
      id: 'export',
      label: t('access.tabs.export'),
      icon: 'download',
    },
  ]
})

function onSelect(tabId: string) {
  const target = ROUTE_MAP[tabId]
  if (target && tabId !== props.activeTab) {
    void router.push(target)
  }
}
</script>

<template>
  <div class="nc-workspace-tabs">
    <DkTabs
      :model-value="activeTab"
      :items="items"
      :label="workspace === 'network' ? t('access.nav.inboundsAndHosts') : t('access.nav.clientsAndSubs')"
      @update:model-value="onSelect"
    />
  </div>
</template>

<style scoped>
.nc-workspace-tabs {
  display: flex;
  align-items: center;
  min-width: 0;
}
</style>
