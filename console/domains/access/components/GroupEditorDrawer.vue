<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkButton,
  DkCheckbox,
  DkDrawer,
  DkField,
  DkSection,
  DkSwitch,
  useToast,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import type {
  CatalogueOverviewResponse,
  Group,
} from '../api/accessApi.ts'
import { useAccessCatalogueMutations } from '../composables/useAccessCatalogue.ts'

const props = defineProps<{
  open: boolean
  groupId: string | null
  initialGroup: Group | null
  overview: CatalogueOverviewResponse
}>()

const emit = defineEmits<{
  'update:open': [value: boolean]
  saved: []
}>()

const { t } = useConsoleI18n()
const toast = useToast()
const { commitEdits } = useAccessCatalogueMutations()

const busy = ref(false)

const name = ref('')
const description = ref('')
const enabled = ref(true)
const selectedHosts = ref<string[]>([])
const selectedInbounds = ref<string[]>([])
const hostFilter = ref('')
const inboundFilter = ref('')

const hostEntries = computed(() =>
  Object.entries(props.overview.catalogue.hosts)
    .map(([id, host]) => ({ id, host }))
    .toSorted((a, b) => (a.host.order ?? 0) - (b.host.order ?? 0)),
)

const filteredHostEntries = computed(() => {
  const q = hostFilter.value.trim().toLowerCase()
  if (!q) return hostEntries.value
  return hostEntries.value.filter(({ host }) => {
    const haystack = `${host.remark} ${host.addresses.join(' ')} ${host.port} ${host.inbound}`.toLowerCase()
    return haystack.includes(q)
  })
})

const inboundEntries = computed(() =>
  Object.entries(props.overview.catalogue.inbounds).map(([id, inbound]) => ({ id, inbound })),
)

const filteredInboundEntries = computed(() => {
  const q = inboundFilter.value.trim().toLowerCase()
  if (!q) return inboundEntries.value
  return inboundEntries.value.filter(({ inbound }) => {
    const haystack = `${inbound.remark} ${inbound.protocol} ${inbound.transport}`.toLowerCase()
    return haystack.includes(q)
  })
})

function resetForm() {
  hostFilter.value = ''
  inboundFilter.value = ''
  const g = props.initialGroup
  if (g) {
    name.value = g.name
    description.value = g.description
    enabled.value = g.enabled
    selectedHosts.value = [...g.hosts]
    selectedInbounds.value = [...g.inbounds]
  } else {
    name.value = ''
    description.value = ''
    enabled.value = true
    selectedHosts.value = []
    selectedInbounds.value = []
  }
}

watch(() => [props.open, props.groupId, props.initialGroup], ([isOpen]) => {
  if (isOpen) resetForm()
}, { immediate: true })

function toggleHost(id: string, checked: boolean) {
  if (checked) {
    if (!selectedHosts.value.includes(id)) selectedHosts.value = [...selectedHosts.value, id]
  } else {
    selectedHosts.value = selectedHosts.value.filter(x => x !== id)
  }
}

function selectAllHosts() {
  const next = new Set(selectedHosts.value)
  for (const entry of filteredHostEntries.value) {
    next.add(entry.id)
  }
  selectedHosts.value = [...next]
}

function clearAllHosts() {
  selectedHosts.value = []
}

function toggleInbound(id: string, checked: boolean) {
  if (checked) {
    if (!selectedInbounds.value.includes(id)) selectedInbounds.value = [...selectedInbounds.value, id]
  } else {
    selectedInbounds.value = selectedInbounds.value.filter(x => x !== id)
  }
}

function selectAllInbounds() {
  const next = new Set(selectedInbounds.value)
  for (const entry of filteredInboundEntries.value) {
    next.add(entry.id)
  }
  selectedInbounds.value = [...next]
}

function clearAllInbounds() {
  selectedInbounds.value = []
}

async function runSubmit() {
  busy.value = true
  try {
    const value: Group = {
      name: name.value.trim(),
      description: description.value.trim(),
      enabled: enabled.value,
      hosts: [...selectedHosts.value],
      inbounds: [...selectedInbounds.value],
    }
    await commitEdits(
      [{ kind: 'group', id: props.groupId, value }],
      { baseRevision: props.overview.revision },
    )
    toast.success(t('access.groups.savedToast', { name: value.name }))
    emit('saved')
    emit('update:open', false)
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkDrawer
    :open="open"
    :title="groupId ? t('access.groups.drawerEditTitle') : t('access.groups.drawerCreateTitle')"
    :subtitle="t('access.groups.drawerSubtitle')"
    width="md"
    @update:open="v => emit('update:open', v)"
  >
    <div class="nc-drawer-form">
      <DkField
        v-model="name"
        :label="t('access.groups.nameLabel')"
        :placeholder="t('access.groups.namePlaceholder')"
        required
      />
      <DkField
        v-model="description"
        :label="t('access.groups.descriptionLabel')"
        :placeholder="t('access.groups.descriptionPlaceholder')"
      />
      <DkSwitch v-model="enabled" justify="between" :label="t('access.groups.enabledLabel')" />

      <DkSection :title="t('access.groups.hostsPickerTitle')">
        <template v-if="hostEntries.length > 0" #actions>
          <div class="nc-picker-actions">
            <DkBadge tone="neutral" size="sm" class="dk-tabular">
              {{ selectedHosts.length }} / {{ hostEntries.length }}
            </DkBadge>
            <DkButton variant="text" size="sm" @click="selectAllHosts">
              {{ t('access.common.selectAll') }}
            </DkButton>
            <DkButton variant="text" size="sm" :disabled="selectedHosts.length === 0" @click="clearAllHosts">
              {{ t('access.common.clearAll') }}
            </DkButton>
          </div>
        </template>
        <p class="nc-picker-helper">{{ t('access.groups.hostsPickerHelper') }}</p>
        <template v-if="hostEntries.length > 0">
          <DkField
            v-model="hostFilter"
            type="search"
            class="nc-picker-filter"
            :placeholder="t('access.groups.hostsFilterPlaceholder')"
            :aria-label="t('access.groups.hostsFilterPlaceholder')"
          />
          <div v-if="filteredHostEntries.length > 0" class="nc-checklist">
            <div v-for="entry in filteredHostEntries" :key="entry.id" class="nc-checklist__item">
              <DkCheckbox
                :model-value="selectedHosts.includes(entry.id)"
                :label="`${entry.host.remark} (${entry.host.addresses[0] ?? ''}:${entry.host.port})`"
                @update:model-value="checked => toggleHost(entry.id, checked)"
              />
              <DkBadge tone="neutral" size="sm">{{ entry.host.inbound }}</DkBadge>
            </div>
          </div>
          <p v-else class="nc-empty-hint">{{ t('access.groups.filterNoMatch') }}</p>
        </template>
        <p v-else class="nc-empty-hint">{{ t('access.groups.hostsPickerEmpty') }}</p>
      </DkSection>

      <DkSection :title="t('access.groups.inboundsPickerTitle')">
        <template v-if="inboundEntries.length > 0" #actions>
          <div class="nc-picker-actions">
            <DkBadge tone="neutral" size="sm" class="dk-tabular">
              {{ selectedInbounds.length }} / {{ inboundEntries.length }}
            </DkBadge>
            <DkButton variant="text" size="sm" @click="selectAllInbounds">
              {{ t('access.common.selectAll') }}
            </DkButton>
            <DkButton variant="text" size="sm" :disabled="selectedInbounds.length === 0" @click="clearAllInbounds">
              {{ t('access.common.clearAll') }}
            </DkButton>
          </div>
        </template>
        <p class="nc-picker-helper">{{ t('access.groups.inboundsPickerHelper') }}</p>
        <template v-if="inboundEntries.length > 0">
          <DkField
            v-model="inboundFilter"
            type="search"
            class="nc-picker-filter"
            :placeholder="t('access.groups.inboundsFilterPlaceholder')"
            :aria-label="t('access.groups.inboundsFilterPlaceholder')"
          />
          <div v-if="filteredInboundEntries.length > 0" class="nc-checklist">
            <div v-for="entry in filteredInboundEntries" :key="entry.id" class="nc-checklist__item">
              <DkCheckbox
                :model-value="selectedInbounds.includes(entry.id)"
                :label="`${entry.inbound.remark} (${entry.inbound.protocol})`"
                @update:model-value="checked => toggleInbound(entry.id, checked)"
              />
            </div>
          </div>
          <p v-else class="nc-empty-hint">{{ t('access.groups.filterNoMatch') }}</p>
        </template>
        <p v-else class="nc-empty-hint">{{ t('access.groups.inboundsPickerEmpty') }}</p>
      </DkSection>
    </div>

    <template #footer>
      <DkButton variant="text" :disabled="busy" @click="emit('update:open', false)">
        {{ t('access.common.cancel') }}
      </DkButton>
      <DkButton variant="filled" icon="check" :loading="busy" @click="runSubmit">
        {{ t('access.common.save') }}
      </DkButton>
    </template>
  </DkDrawer>
</template>

<style scoped>
.nc-drawer-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.nc-picker-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.nc-picker-helper {
  margin: 0 0 8px;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
.nc-picker-filter {
  margin-bottom: 8px;
}
.nc-checklist {
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-height: 220px;
  overflow-y: auto;
  padding: 8px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}
.nc-checklist__item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nc-empty-hint {
  margin: 0;
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}
</style>
