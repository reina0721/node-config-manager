<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { computed, ref, watch } from 'vue'
import { reportApiErrorToast, useJobTracker } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkDataTable,
  DkDialog,
  DkText,
  useToast,
  type DkTableColumn,
} from '~/ui'
import {
  applyPresetDefaults,
  type ConfigPresetDefaultsResponse,
} from '../api/configApi.ts'

const props = defineProps<{
  open: boolean
  presetId: string
  presetName?: string
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  applied: [jobId: string]
}>()

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const loadingPreview = ref(false)
const applying = ref(false)
const preview = ref<ConfigPresetDefaultsResponse | null>(null)
const loadError = ref<string | null>(null)

const displayPreset = computed(() => props.presetName || props.presetId)

const diffRows = computed(() =>
  (preview.value?.changes ?? []).map(c => ({
    field: c.field,
    before: JSON.stringify(c.before),
    after: JSON.stringify(c.after),
    protected: c.protected,
  })),
)

const diffColumns = computed<
  DkTableColumn<{ field: string; before: string; after: string; protected: boolean }>[]
>(() => [
  { key: 'field', label: t('config.node.diffColField'), minWidth: '180px' },
  { key: 'before', label: t('config.node.diffColBefore'), minWidth: '140px' },
  { key: 'after', label: t('config.node.diffColAfter'), minWidth: '140px' },
  { key: 'protected', label: t('config.node.diffColLevel'), width: '110px' },
])

let requestSeq = 0

async function loadDiffPreview() {
  if (!props.presetId) return
  const seq = ++requestSeq
  loadingPreview.value = true
  preview.value = null
  loadError.value = null
  try {
    const res = await applyPresetDefaults({
      preset: props.presetId,
      apply: false,
    })
    if (seq !== requestSeq || !props.open) return
    preview.value = res
  } catch (err) {
    if (seq !== requestSeq || !props.open) return
    if (err instanceof Error && err.name === 'StepUpCancelledError') {
      emit('update:open', false)
      return
    }
    reportApiErrorToast(err)
    loadError.value = err instanceof Error ? err.message : t('config.presets.previewFailed')
  } finally {
    if (seq === requestSeq) {
      loadingPreview.value = false
    }
  }
}

watch(
  () => [props.open, props.presetId] as const,
  ([isOpen, id]) => {
    if (isOpen && id) {
      void loadDiffPreview()
    } else if (!isOpen) {
      requestSeq += 1
      loadingPreview.value = false
      preview.value = null
      loadError.value = null
    }
  },
  { immediate: true },
)

async function onConfirmApply() {
  if (!props.presetId || !preview.value) return
  applying.value = true
  try {
    const res = await applyPresetDefaults({
      preset: props.presetId,
      apply: true,
      confirm: props.presetId,
      expected_revision: preview.value.revision,
    })
    emit('update:open', false)
    toast.success(t('config.presets.applySubmitted', { preset: displayPreset.value }))
    if (res.job) {
      emit('applied', res.job)
      void jobTracker
        .pollJob(res.job, 1200, 300)
        .then(async (status) => {
          if (status.ok === false) {
            const failedStep = status.steps?.find(s => s.status === 'failed')?.detail
            toast.error(
              t('config.node.applyFailedTitle'),
              failedStep || status.message || status.error || undefined,
            )
          }
          await Promise.all([
            queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
            queryClient.invalidateQueries({ queryKey: ['nodectl', 'config-revisions'] }),
            queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] }),
          ])
        })
        .catch((err: unknown) => {
          reportApiErrorToast(err)
        })
    }
  } catch (err) {
    if (!(err instanceof Error && err.name === 'StepUpCancelledError')) {
      reportApiErrorToast(err)
    }
  } finally {
    applying.value = false
  }
}
</script>

<template>
  <DkDialog
    :open="open"
    :title="t('config.presets.applyDialogTitle', { preset: displayPreset })"
    :description="t('config.presets.applyDialogDesc')"
    size="lg"
    tier="confirm"
    :dismissible="!applying"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-preset-dialog-body">
      <DkBanner
        tone="info"
        :title="t('config.presets.preserveTitle')"
        :description="t('config.presets.preserveDesc')"
      />

      <DkBanner
        v-if="loadError"
        tone="danger"
        :title="t('config.presets.previewFailed')"
        :description="loadError"
      />

      <DkDataTable
        v-else
        :rows="diffRows"
        :columns="diffColumns"
        row-key="field"
        :max-height="360"
        :loading="loadingPreview"
        :empty-title="t('config.presets.noDiffTitle')"
      >
        <template #cell-field="{ row }">
          <DkText as="code" variant="mono">{{ row.field }}</DkText>
        </template>
        <template #cell-before="{ row }">
          <DkText as="code" variant="mono" tone="muted">{{ row.before }}</DkText>
        </template>
        <template #cell-after="{ row }">
          <DkText as="code" variant="mono">{{ row.after }}</DkText>
        </template>
        <template #cell-protected="{ row }">
          <DkBadge :tone="row.protected ? 'warning' : 'success'" size="sm">
            {{ row.protected ? t('config.node.protectedBadge') : t('config.node.safeBadge') }}
          </DkBadge>
        </template>
      </DkDataTable>
    </div>

    <template #footer>
      <DkButton variant="text" :disabled="applying" @click="emit('update:open', false)">
        {{ t('config.common.cancel') }}
      </DkButton>
      <DkButton
        v-if="loadError"
        variant="tonal"
        :loading="loadingPreview"
        @click="loadDiffPreview"
      >
        {{ t('config.common.refresh') }}
      </DkButton>
      <DkButton
        variant="filled"
        :disabled="loadingPreview || !preview || diffRows.length === 0"
        :loading="applying"
        @click="onConfirmApply"
      >
        {{ t('config.presets.confirmApplyButton', { count: diffRows.length }) }}
      </DkButton>
    </template>
  </DkDialog>
</template>

<style scoped>
.nc-preset-dialog-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
</style>
