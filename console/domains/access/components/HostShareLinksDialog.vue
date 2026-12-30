<script setup lang="ts">
import { reportApiErrorToast, useScopedQuery } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkButton,
  DkCopyable,
  DkDialog,
  DkEmptyState,
  DkSelect,
  DkSpinner,
  useToast,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import {
  fetchProxyAccess,
  fetchShareLinks,
  type ShareLinksResponse,
} from '../api/accessApi.ts'

const props = withDefaults(
  defineProps<{
    open: boolean
    hostIds?: readonly string[]
    inbounds?: readonly string[]
    groupId?: string | null
    initialDeviceId?: string | null
    title?: string
  }>(),
  {
    hostIds: () => [],
    inbounds: () => [],
    groupId: null,
    initialDeviceId: null,
    title: undefined,
  },
)

const emit = defineEmits<{
  'update:open': [value: boolean]
}>()

const { t } = useConsoleI18n()
const toast = useToast()

const selectedDeviceId = ref<string>('')
const loading = ref(false)
const response = ref<ShareLinksResponse | null>(null)

const proxyAccessQuery = useScopedQuery({
  queryKey: ['nodectl', 'proxy-access'],
  queryFn: async () => {
    try {
      return await fetchProxyAccess()
    } catch {
      return null
    }
  },
  retry: false,
})

const deviceOptions = computed<DkSelectOption[]>(() => {
  const opts: DkSelectOption[] = [
    { value: '', label: t('access.shareLinks.nodeDefaultIdentity') },
  ]
  const data = proxyAccessQuery.data.value?.data
  if (!data) return opts
  const acctMap = new Map(data.accounts.map(a => [a.id, a.username]))
  for (const dev of data.devices) {
    if (!dev.active) continue
    const user = acctMap.get(dev.account_id)
    const label = user ? `${user} / ${dev.label || dev.id.slice(0, 8)}` : (dev.label || dev.id.slice(0, 8))
    opts.push({ value: dev.id, label })
  }
  return opts
})

async function loadLinks() {
  if (!props.open) return
  loading.value = true
  try {
    response.value = await fetchShareLinks({
      host_ids: props.hostIds.length ? [...props.hostIds] : [],
      inbounds: props.inbounds.length ? [...props.inbounds] : [],
      group_id: props.groupId || null,
      device_id: selectedDeviceId.value || null,
      include_qr: true,
    })
  } catch (err) {
    reportApiErrorToast(err)
    response.value = null
  } finally {
    loading.value = false
  }
}

watch(
  () => [props.open, props.hostIds.join(','), props.inbounds.join(','), props.groupId ?? '', props.initialDeviceId ?? ''],
  ([isOpen]) => {
    if (isOpen) {
      selectedDeviceId.value = props.initialDeviceId ?? ''
      void loadLinks()
    } else {
      response.value = null
    }
  },
  { immediate: true },
)

watch(selectedDeviceId, () => {
  if (props.open) {
    void loadLinks()
  }
})

async function copyBundle() {
  const bundle = response.value?.bundle_base64
  if (!bundle) return
  try {
    await navigator.clipboard.writeText(bundle)
    toast.success(t('access.shareLinks.bundleCopiedToast', { count: response.value?.links.length ?? 0 }))
  } catch (err) {
    reportApiErrorToast(err)
  }
}

function qrDataUrl(svg: string): string {
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`
}
</script>

<template>
  <DkDialog
    :open="open"
    :title="title || t('access.shareLinks.title')"
    :description="t('access.shareLinks.description')"
    size="lg"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-share-controls">
      <DkSelect
        v-model="selectedDeviceId"
        :label="t('access.shareLinks.identityLabel')"
        :options="deviceOptions"
      />
      <div class="nc-share-controls__actions">
        <DkBadge v-if="response" tone="info" size="sm">
          {{ t('access.shareLinks.linksCount', { count: response.links.length }) }}
        </DkBadge>
        <DkButton
          v-if="response && response.links.length > 0"
          variant="tonal"
          size="sm"
          icon="copy"
          @click="copyBundle"
        >
          {{ t('access.shareLinks.copyBundleAction') }}
        </DkButton>
      </div>
    </div>

    <div v-if="loading" class="nc-share-loading">
      <DkSpinner />
    </div>

    <div v-else-if="response && response.links.length > 0" class="nc-share-grid">
      <div v-for="(item, idx) in response.links" :key="`${item.remark}-${item.address}-${idx}`" class="nc-share-card">
        <div class="nc-share-card__header">
          <strong class="nc-share-card__remark">{{ item.remark }}</strong>
          <div class="nc-share-card__badges">
            <DkBadge tone="info" size="sm">{{ item.scheme }}</DkBadge>
            <DkBadge tone="neutral" size="sm">{{ item.security }}</DkBadge>
            <DkBadge tone="neutral" size="sm">{{ item.transport }}</DkBadge>
          </div>
        </div>
        <div class="nc-share-card__body">
          <img
            v-if="item.qr_svg"
            :src="qrDataUrl(item.qr_svg)"
            :alt="t('access.shareLinks.qrAlt', { remark: item.remark })"
            class="nc-qr-img"
            width="160"
            height="160"
          />
          <div class="nc-share-card__meta">
            <code class="nc-share-card__addr">{{ item.address }}:{{ item.port }}</code>
            <DkCopyable :value="item.uri" mono />
          </div>
        </div>
      </div>
    </div>

    <DkEmptyState
      v-else
      icon="link"
      :title="t('access.shareLinks.emptyTitle')"
      :description="t('access.shareLinks.emptyDesc')"
    />

    <template #footer>
      <DkButton variant="text" @click="emit('update:open', false)">
        {{ t('access.common.close') }}
      </DkButton>
    </template>
  </DkDialog>
</template>

<style scoped>
.nc-share-controls {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 16px;
}
.nc-share-controls__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.nc-share-loading {
  display: flex;
  justify-content: center;
  padding: 36px 0;
}
.nc-share-grid {
  display: flex;
  flex-direction: column;
  gap: 12px;
  max-height: 60vh;
  overflow-y: auto;
  padding-right: 4px;
}
.nc-share-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}
.nc-share-card__header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}
.nc-share-card__remark {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-semibold);
}
.nc-share-card__badges {
  display: flex;
  align-items: center;
  gap: 6px;
}
.nc-share-card__body {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
}
.nc-qr-img {
  width: 152px;
  height: 152px;
  border-radius: var(--dk-radius-sm);
  background: #ffffff;
  padding: 6px;
  flex-shrink: 0;
}
.nc-share-card__meta {
  display: flex;
  flex-direction: column;
  gap: 8px;
  flex: 1 1 240px;
  min-width: 0;
}
.nc-share-card__addr {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
