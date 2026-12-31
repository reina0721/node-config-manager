<script setup lang="ts">
import { useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast, useJobTracker } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkBanner,
  DkButton,
  DkDrawer,
  DkField,
  DkIcon,
  DkSettingGroup,
  DkSettingRow,
  DkSpinner,
  DkSwitch,
  useToast,
} from '~/ui'
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import {
  applyTrafficNodeConfig,
  fetchTrafficNodeConfig,
  previewTrafficNodeConfig,
  type CnWarp,
  type ConfigResponse,
} from '../api/trafficApi.ts'

export type WarpDrawerMode = 'warp' | 'cn-warp'

const props = defineProps<{
  open: boolean
  mode: WarpDrawerMode
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  saved: []
}>()

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()
const jobTracker = useJobTracker()

const loading = ref(false)
const saving = ref(false)
const loadError = ref<string | null>(null)
const draft = ref<ConfigResponse['config'] | null>(null)
const baseline = ref<ConfigResponse['config'] | null>(null)
const cnWarpDefaults = ref<Partial<CnWarp> | null>(null)

const isCnWarp = computed(() => props.mode === 'cn-warp')

const drawerTitle = computed(() =>
  isCnWarp.value
    ? t('traffic.egress.warpDrawer.cnWarpTitle')
    : t('traffic.egress.warpDrawer.warpTitle'),
)

const drawerSubtitle = computed(() =>
  isCnWarp.value
    ? t('traffic.egress.warpDrawer.cnWarpSubtitle')
    : t('traffic.egress.warpDrawer.warpSubtitle'),
)

let requestSeq = 0
let alive = true

onBeforeUnmount(() => {
  alive = false
  requestSeq += 1
})

async function loadConfig() {
  const seq = ++requestSeq
  loading.value = true
  loadError.value = null
  try {
    const res = await fetchTrafficNodeConfig()
    if (!alive || seq !== requestSeq || !props.open) return
    baseline.value = JSON.parse(JSON.stringify(res.config)) as ConfigResponse['config']
    draft.value = JSON.parse(JSON.stringify(res.config)) as ConfigResponse['config']
    const caps = res.capabilities as { cn_warp_defaults?: Partial<CnWarp> } | null | undefined
    cnWarpDefaults.value = caps?.cn_warp_defaults ?? null
  } catch (err) {
    if (!alive || seq !== requestSeq || !props.open) return
    loadError.value = err instanceof Error ? err.message : t('traffic.common.commitFailed')
    reportApiErrorToast(err)
  } finally {
    if (alive && seq === requestSeq) {
      loading.value = false
    }
  }
}

watch(
  () => [props.open, props.mode] as const,
  ([isOpen]) => {
    if (isOpen) {
      void loadConfig()
    } else {
      requestSeq += 1
      draft.value = null
      baseline.value = null
      cnWarpDefaults.value = null
      loadError.value = null
      loading.value = false
      saving.value = false
    }
  },
  { immediate: true },
)

function setCnWarpEnabled(nextEnabled: boolean) {
  if (!draft.value) return
  if (!draft.value.cn_warp) {
    if (!nextEnabled) return
    const defaults = cnWarpDefaults.value
    draft.value.cn_warp = {
      enabled: true,
      interface: defaults?.interface || 'warp-cn',
      config_file: defaults?.config_file || '/etc/usque-cn/config.json',
      routing_table: defaults?.routing_table ?? 5271,
      rule_priority: defaults?.rule_priority ?? 15271,
      socket_mark: defaults?.socket_mark ?? 5271,
      geodata_dir:
        baseline.value?.cn_warp?.geodata_dir
        || defaults?.geodata_dir
        || '/var/lib/nodectl-geodata/202612290344',
    }
  } else {
    draft.value.cn_warp.enabled = nextEnabled
  }
}

async function onSaveAndApply() {
  if (!draft.value) return
  const seq = ++requestSeq
  saving.value = true
  try {
    const preview = await previewTrafficNodeConfig({ config: draft.value })
    if (!alive || seq !== requestSeq) return
    const task = await applyTrafficNodeConfig({
      plan: preview.plan,
      confirm: preview.plan,
    })
    if (!alive || seq !== requestSeq) return
    const status = await jobTracker.pollJob(task.job, 1000, 180)
    if (!alive || seq !== requestSeq) return
    if (status.ok === false) {
      const failedStep = status.steps?.find(s => s.status === 'failed')?.detail
      toast.error(
        t('traffic.common.commitFailed'),
        failedStep || status.message || status.error || undefined,
      )
      return
    }
    toast.success(t('traffic.egress.warpDrawer.savedToast'))
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'network'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'catalogue'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'config'] }),
      queryClient.invalidateQueries({ queryKey: ['nodectl', 'overview'] }),
    ])
    if (!alive || seq !== requestSeq) return
    emit('saved')
    emit('update:open', false)
  } catch (err) {
    if (!alive || seq !== requestSeq) return
    reportApiErrorToast(err)
  } finally {
    if (alive && seq === requestSeq) {
      saving.value = false
    }
  }
}
</script>

<template>
  <DkDrawer
    :open="open"
    :title="drawerTitle"
    :subtitle="drawerSubtitle"
    width="md"
    @update:open="v => emit('update:open', v)"
  >
    <div v-if="loading" class="nc-warp-loading">
      <DkSpinner />
      <span class="nc-muted">{{ t('traffic.egress.warpDrawer.loading') }}</span>
    </div>

    <DkBanner v-else-if="loadError" tone="danger" :title="loadError" />

    <div v-else-if="draft" class="nc-warp-form">
      <DkSettingGroup
        v-if="!isCnWarp"
        icon="shield"
        :title="t('traffic.egress.warpCardTitle')"
      >
        <DkSettingRow
          :title="t('traffic.egress.warpDrawer.warpEnabledLabel')"
          :description="t('traffic.egress.warpDrawer.warpEnabledDesc')"
        >
          <DkSwitch
            v-model="draft.warp.enabled"
            :aria-label="t('traffic.egress.warpDrawer.warpEnabledLabel')"
          />
        </DkSettingRow>
        <DkSettingRow
          :title="t('traffic.egress.warpDrawer.takeOverRouteLabel')"
          :description="t('traffic.egress.warpDrawer.takeOverRouteDesc')"
        >
          <DkSwitch
            v-model="draft.warp.take_over_default_route"
            :aria-label="t('traffic.egress.warpDrawer.takeOverRouteLabel')"
          />
        </DkSettingRow>
        <details class="nc-warp-advanced">
          <summary class="nc-warp-advanced__summary">
            <span>{{ t('traffic.egress.warpDrawer.advancedNetworkTitle') }}</span>
            <DkIcon name="chevron-down" :size="14" class="nc-warp-advanced__chevron" />
          </summary>
          <div class="nc-warp-advanced__body">
            <DkSettingRow :title="t('traffic.egress.warpDrawer.configFileLabel')">
              <div class="nc-readonly-row">
                <DkField :model-value="draft.warp.config_file" readonly disabled />
                <DkBadge tone="neutral" size="sm">{{ t('traffic.egress.warpDrawer.readOnlyBadge') }}</DkBadge>
              </div>
            </DkSettingRow>
          </div>
        </details>
      </DkSettingGroup>

      <DkSettingGroup
        v-else
        icon="network"
        :title="t('traffic.egress.cnWarpCardTitle')"
      >
        <DkSettingRow
          :title="t('traffic.egress.warpDrawer.cnWarpEnabledLabel')"
          :description="t('traffic.egress.warpDrawer.cnWarpEnabledDesc')"
        >
          <DkSwitch
            :model-value="Boolean(draft.cn_warp?.enabled)"
            :aria-label="t('traffic.egress.warpDrawer.cnWarpEnabledLabel')"
            @update:model-value="v => setCnWarpEnabled(Boolean(v))"
          />
        </DkSettingRow>

        <details v-if="draft.cn_warp?.enabled" class="nc-warp-advanced">
          <summary class="nc-warp-advanced__summary">
            <span>{{ t('traffic.egress.warpDrawer.advancedNetworkTitle') }}</span>
            <DkIcon name="chevron-down" :size="14" class="nc-warp-advanced__chevron" />
          </summary>
          <div class="nc-warp-advanced__body">
            <DkSettingRow :title="t('traffic.egress.warpDrawer.cnWarpIfaceLabel')">
              <DkField v-model="draft.cn_warp.interface" />
            </DkSettingRow>
            <DkSettingRow :title="t('traffic.egress.warpDrawer.cnWarpTableLabel')">
              <DkField
                :model-value="String(draft.cn_warp.routing_table)"
                type="number"
                @update:model-value="v => { const n = Number(v); if (draft?.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.routing_table = n }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('traffic.egress.warpDrawer.cnWarpPriorityLabel')">
              <DkField
                :model-value="String(draft.cn_warp.rule_priority)"
                type="number"
                @update:model-value="v => { const n = Number(v); if (draft?.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.rule_priority = n }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('traffic.egress.warpDrawer.cnWarpMarkLabel')">
              <DkField
                :model-value="String(draft.cn_warp.socket_mark)"
                type="number"
                @update:model-value="v => { const n = Number(v); if (draft?.cn_warp && v !== '' && Number.isFinite(n)) draft.cn_warp.socket_mark = n }"
              />
            </DkSettingRow>
            <DkSettingRow :title="t('traffic.egress.warpDrawer.cnWarpConfigFileLabel')">
              <div class="nc-readonly-row">
                <DkField :model-value="draft.cn_warp.config_file" readonly disabled />
                <DkBadge tone="neutral" size="sm">{{ t('traffic.egress.warpDrawer.readOnlyBadge') }}</DkBadge>
              </div>
            </DkSettingRow>
            <DkSettingRow :title="t('traffic.egress.warpDrawer.cnWarpGeodataLabel')">
              <div class="nc-readonly-row">
                <DkField :model-value="draft.cn_warp.geodata_dir" readonly disabled />
                <DkBadge tone="neutral" size="sm">{{ t('traffic.egress.warpDrawer.readOnlyBadge') }}</DkBadge>
              </div>
            </DkSettingRow>
          </div>
        </details>
      </DkSettingGroup>
    </div>

    <template #footer>
      <DkButton variant="text" :disabled="saving" @click="emit('update:open', false)">
        {{ t('traffic.common.cancel') }}
      </DkButton>
      <DkButton
        variant="filled"
        icon="check"
        :loading="saving"
        :disabled="loading || !draft"
        @click="onSaveAndApply"
      >
        {{ t('traffic.common.saveAndApply') }}
      </DkButton>
    </template>
  </DkDrawer>
</template>

<style scoped>
.nc-warp-loading {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 20px 0;
}

.nc-warp-form {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.nc-readonly-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.nc-warp-advanced {
  margin-top: 8px;
  border-radius: var(--dk-radius-md);
  border: 1px solid var(--md-sys-color-outline-variant);
  background: var(--md-sys-color-surface-container-low);
}

.nc-warp-advanced__summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 12px;
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface-variant);
  cursor: pointer;
  list-style: none;
  user-select: none;
}

.nc-warp-advanced__summary::-webkit-details-marker {
  display: none;
}

.nc-warp-advanced__chevron {
  transition: transform 0.16s ease;
}

.nc-warp-advanced[open] .nc-warp-advanced__chevron {
  transform: rotate(180deg);
}

.nc-warp-advanced__body {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 8px 12px 12px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}

.nc-muted {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
