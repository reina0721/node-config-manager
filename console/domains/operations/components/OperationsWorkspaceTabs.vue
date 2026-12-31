<script setup lang="ts">
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { useConsoleI18n } from '~/platform/i18n'
import { DkTabs, type DkTabItem } from '~/ui'

export type OperationsWorkspaceTab =
  | 'fleet'
  | 'services'
  | 'versions'
  | 'backups'
  | 'diagnostics'
  | 'jobs'

const props = defineProps<{
  active: OperationsWorkspaceTab
}>()

const { t } = useConsoleI18n()
const router = useRouter()

const TAB_ROUTES: Record<OperationsWorkspaceTab, string> = {
  fleet: '/operations/fleet',
  services: '/operations/services',
  versions: '/operations/versions',
  backups: '/operations/backups',
  diagnostics: '/operations/diagnostics',
  jobs: '/operations/jobs',
}

const items = computed<DkTabItem[]>(() => [
  { id: 'fleet', label: t('operations.tabs.fleet'), icon: 'network' },
  { id: 'services', label: t('operations.tabs.services'), icon: 'cpu' },
  { id: 'versions', label: t('operations.tabs.versions'), icon: 'git-commit-horizontal' },
  { id: 'backups', label: t('operations.tabs.backups'), icon: 'archive' },
  { id: 'diagnostics', label: t('operations.tabs.diagnostics'), icon: 'terminal' },
  { id: 'jobs', label: t('operations.tabs.jobs'), icon: 'activity' },
])

function onSelect(id: string) {
  const target = TAB_ROUTES[id as OperationsWorkspaceTab]
  if (target && id !== props.active) {
    void router.push(target)
  }
}
</script>

<template>
  <nav class="nc-workspace-tabs" :aria-label="t('operations.nav.workspace')">
    <DkTabs
      :model-value="active"
      :items="items"
      :label="t('operations.nav.workspace')"
      @update:model-value="onSelect"
    />
  </nav>
</template>

<style scoped>
.nc-workspace-tabs {
  margin-bottom: 12px;
}
</style>
