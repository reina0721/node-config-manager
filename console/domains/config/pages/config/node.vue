<script setup lang="ts">
import { useQuery } from '@tanstack/vue-query'
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkButton,
  DkElevatedCard,
  DkField,
  DkKeyValue,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { ref, watch } from 'vue'
import { fetchNodeConfig, previewNodeConfig, type ConfigPreviewResponse } from '../../api/configApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()

const query = useQuery({ queryKey: ['nodectl', 'config', 'node'], queryFn: fetchNodeConfig })
const draftJson = ref('')
const previewResult = ref<ConfigPreviewResponse | null>(null)
const previewBusy = ref(false)

watch(
  () => query.data.value,
  (val) => {
    if (val && !draftJson.value) {
      draftJson.value = JSON.stringify(val.config, null, 2)
    }
  },
  { immediate: true },
)

async function runPreview() {
  previewBusy.value = true
  try {
    const parsed = JSON.parse(draftJson.value)
    previewResult.value = await previewNodeConfig({ config: parsed })
    toast.success(t('config.node.previewReady'))
  } catch (err) {
    reportApiErrorToast(err, t('config.node.previewFailed'))
  } finally {
    previewBusy.value = false
  }
}

function resetDraft() {
  if (query.data.value) {
    draftJson.value = JSON.stringify(query.data.value.config, null, 2)
    previewResult.value = null
  }
}
</script>

<template>
  <DkWorkPage :title="t('config.node.title')" :description="t('config.node.description')">
    <template #actions>
      <DkButton variant="tonal" icon="rotate-ccw" @click="resetDraft">
        {{ t('config.node.reset') }}
      </DkButton>
      <DkButton variant="filled" icon="git-compare" :loading="previewBusy" @click="runPreview">
        {{ t('config.node.preview') }}
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkElevatedCard v-if="query.data.value">
        <DkKeyValue
          :items="[
            { key: 'preset', label: t('config.node.preset'), value: query.data.value.preset },
            { key: 'revision', label: t('config.node.revision'), value: query.data.value.revision.slice(0, 16) },
            { key: 'policy', label: t('config.node.policyProfile'), value: query.data.value.policy.profile },
          ]"
        />
      </DkElevatedCard>

      <DkElevatedCard>
        <DkField
          v-model="draftJson"
          type="textarea"
          :rows="18"
          :label="t('config.node.editorLabel')"
          :supporting-text="t('config.node.editorHint')"
        />
      </DkElevatedCard>

      <DkElevatedCard v-if="previewResult">
        <DkKeyValue
          :items="[
            { key: 'planId', label: t('config.node.planId'), value: previewResult.plan },
            { key: 'changes', label: t('config.node.changeCount'), value: String(previewResult.changes.length) },
          ]"
        />
        <div class="nc-diff-list">
          <DkTonalRow v-for="diff in previewResult.changes" :key="diff.field">
            <code>{{ diff.field }}</code>
            <DkBadge :tone="diff.protected ? 'warning' : 'info'">
              {{ diff.protected ? 'protected' : 'safe' }}
            </DkBadge>
          </DkTonalRow>
        </div>
      </DkElevatedCard>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-diff-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 12px;
}
</style>
