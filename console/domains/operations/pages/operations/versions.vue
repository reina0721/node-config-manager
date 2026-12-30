<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkGrid,
  DkKeyValue,
  DkSettingGroup,
  DkTonalRow,
  DkWorkPage,
} from '~/ui'
import { computed } from 'vue'
import { fetchVersions } from '../../api/operationsApi.ts'

const { t } = useConsoleI18n()

const query = useQuery({
  queryKey: ['nodectl', 'versions'],
  queryFn: fetchVersions,
})

const payload = computed(() => query.data.value?.data)

const componentsList = computed(() =>
  Object.entries(payload.value?.components ?? {}).map(([name, version]) => ({ name, version })),
)
</script>

<template>
  <DkWorkPage :title="t('operations.versions.title')" :description="t('operations.versions.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        {{ t('operations.common.refresh') }}
      </DkButton>
    </template>

    <DkAsyncBoundary
      :loading="query.isFetching.value"
      :has-data="Boolean(query.data.value)"
      :resolved="query.isSuccess.value"
      :error="query.error.value"
      show-progress
      @retry="query.refetch()"
    >
      <DkSettingGroup icon="package" :title="t('operations.versions.pointerTitle')">
        <DkKeyValue
          :columns="3"
          :items="[
            { key: 'nodectl', label: t('operations.versions.nodectlLabel'), value: payload?.nodectl || '—', mono: true },
            { key: 'current', label: t('operations.versions.currentReleaseLabel'), value: payload?.current_release || t('operations.common.none'), mono: true },
            { key: 'previous', label: t('operations.versions.previousReleaseLabel'), value: payload?.previous_release || t('operations.common.none'), mono: true },
          ]"
        />
      </DkSettingGroup>

      <DkSettingGroup
        icon="cpu"
        :title="t('operations.versions.componentsTitle')"
        :description="t('operations.versions.componentsDesc')"
      >
        <DkGrid :columns="2" gap="sm">
          <DkTonalRow
            v-for="item in componentsList"
            :key="item.name"
            :label="item.name"
            :description="t('operations.versions.pinnedDesc')"
          >
            <DkBadge tone="primary" size="sm">{{ item.version }}</DkBadge>
          </DkTonalRow>
        </DkGrid>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>
