<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import { DkElevatedCard, DkEmptyState, DkWorkPage } from '~/ui'

const { t } = useConsoleI18n()
</script>

<template>
  <DkWorkPage :title="t('operations.backups.title')" :description="t('operations.backups.description')">
    <DkElevatedCard>
      <DkEmptyState
        icon="archive"
        :title="t('operations.backups.emptyTitle')"
        :description="t('operations.backups.emptyDescription')"
      />
    </DkElevatedCard>
  </DkWorkPage>
</template>
