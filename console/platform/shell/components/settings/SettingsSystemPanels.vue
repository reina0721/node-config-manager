<script setup lang="ts">
import { clearApiDiagnostics, detectDevicePreferences, getApiDiagnostics, listAvailableTimezones } from '~/sdk'
import type {
  DefaultPageSizePreset,
  UserVisualSettings,
  WorkbenchDevicePreferences,
} from '~/sdk'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkButton,
  DkKbd,
  DkKeyValue,
  DkOptionCard,
  DkSegmentedControl,
  DkSelect,
  DkSettingGroup,
  DkSettingRow,
  DkStageTransition,
  DkSwitch,
  DkTabs,
  DkText,
  DkTonalRow,
  normalizeHexColor,
  type DkKeyValueItem,
  type DkSegmentOption,
  type DkSelectOption,
} from '~/ui'
import { computed, ref } from 'vue'
import { useConsoleKernel } from '../../registry.ts'

const props = defineProps<{
  mode: 'language' | 'preferences' | 'shortcuts' | 'diagnostics'
  visualSettings: UserVisualSettings
  wbPrefs: WorkbenchDevicePreferences
  isDark: boolean
  filterQuery?: string
}>()

const emit = defineEmits<{
  saveVisual: [patch: Partial<UserVisualSettings>]
  saveWorkbench: [patch: Partial<WorkbenchDevicePreferences> & { clearTablePageSizes?: boolean }]
  resetAll: []
}>()

const { t, supportedLocales, localeLabels } = useConsoleI18n()
const { getDiagnostics } = useConsoleKernel()
const diagTick = ref(0)
const recentErrors = computed(() => {
  void diagTick.value
  return getApiDiagnostics().filter(d => d.status >= 400 || d.status === 0)
})
function clearErrors() {
  clearApiDiagnostics()
  diagTick.value += 1
}

const LOCALE_NATIVE_SUB: Record<string, string> = {
  'zh-Hans': 'Simplified Chinese · zh-Hans',
  'zh-Hant': 'Traditional Chinese · zh-Hant',
  en: 'International English · en',
  ja: 'Japanese · ja',
  ko: 'Korean · ko',
}

const localeCards = computed(() =>
  supportedLocales.map(code => ({
    value: code,
    title: localeLabels[code] ?? code,
    description: LOCALE_NATIVE_SUB[code] ?? code,
  })),
)

const deviceTimezone = computed(() => detectDevicePreferences().timezone)
const timezoneOptions = computed<DkSelectOption[]>(() =>
  listAvailableTimezones([props.visualSettings.timezone, deviceTimezone.value]).map(zone => ({
    value: zone,
    label: zone,
  })),
)

const unitOptions = computed<DkSegmentOption[]>(() => [
  { value: 'metric', label: t('shell.appearance.units.metric') },
  { value: 'imperial', label: t('shell.appearance.units.imperial') },
])

const pageSizeOptions = computed<DkSegmentOption[]>(() => [
  { value: '10', label: '10' },
  { value: '20', label: '20' },
  { value: '50', label: '50' },
  { value: '100', label: '100' },
])

const rememberedTableCount = computed(() => Object.keys(props.wbPrefs.tablePageSizes).length)

const shortcutRows = computed(() => [
  { id: 'palette', keys: ['Ctrl', 'K'], desc: t('shell.settings.scPalette') },
  { id: 'settings', keys: ['Ctrl', ','], desc: t('shell.settings.scSettings') },
  { id: 'search', keys: ['/'], desc: t('shell.settings.scSearch') },
  { id: 'queue', keys: ['J', 'K'], desc: t('shell.settings.scQueueMove') },
  { id: 'diagnostics', keys: ['Ctrl', 'Shift', 'D'], desc: t('shell.settings.scDiagnostics') },
  { id: 'escape', keys: ['Esc'], desc: t('shell.settings.scEscape') },
])

const diagTab = ref('extensions')
const snapshot = computed(() => getDiagnostics())
const diagTabs = computed(() => [
  { id: 'extensions', label: t('shell.diagExtensions'), badge: snapshot.value.extensions.length },
  { id: 'slots', label: t('shell.diagSlots'), badge: snapshot.value.extensionPoints.length },
  { id: 'errors', label: t('shell.diagErrors'), badge: recentErrors.value.length },
])

const activeTokenItems = computed<DkKeyValueItem[]>(() => [
  {
    key: 'theme',
    label: t('shell.appearance.mode'),
    value: `${props.visualSettings.themeType} (${props.isDark ? 'dark' : 'light'})`,
  },
  {
    key: 'seed',
    label: t('shell.themePalette'),
    value: normalizeHexColor(props.visualSettings.themeColorCustom || props.visualSettings.themeColor),
    mono: true,
    copyable: true,
  },
  {
    key: 'radius',
    label: t('shell.settings.radiusLabel'),
    value: props.visualSettings.sharpAppearanceMode ? 'sharp (0)' : props.wbPrefs.radiusPreset,
    mono: true,
  },
  {
    key: 'density',
    label: t('shell.appearance.density'),
    value: `${props.wbPrefs.density} · ${Math.round(props.wbPrefs.fontScale * 100)}%`,
    mono: true,
  },
  {
    key: 'motion',
    label: t('shell.settings.motionScaleLabel'),
    value: `${props.wbPrefs.motionScale}x · ${props.wbPrefs.pageTransitionStyle} · ripple:${props.wbPrefs.rippleEnabled ? 'on' : 'off'}`,
    mono: true,
  },
  {
    key: 'loading',
    label: t('shell.appearance.loadingStyle'),
    value: `${props.wbPrefs.loadingStyle} (${props.wbPrefs.skeletonAnimation})`,
    mono: true,
  },
])

function matchesSearch(...terms: string[]): boolean {
  const q = (props.filterQuery ?? '').trim().toLowerCase()
  if (!q) return true
  return terms.some(term => term.toLowerCase().includes(q))
}

const showLanguage = computed(() =>
  props.mode === 'language'
  && matchesSearch(
    t('shell.settings.langGroupTitle'),
    t('shell.appearance.timezone'),
    t('shell.appearance.unitSystem'),
    'language',
    'locale',
    'timezone',
    '中文',
    'english',
    '日本語',
    '한국어',
  ),
)

const showPreferences = computed(() =>
  props.mode === 'preferences'
  && matchesSearch(
    t('shell.settings.prefGroupTitle'),
    t('shell.appearance.dataSaverMode'),
    t('shell.settings.defaultPageSizeLabel'),
    t('shell.settings.resetAllLabel'),
    'data',
    'page',
    'table',
    'reset',
  ),
)

const showShortcuts = computed(() =>
  props.mode === 'shortcuts'
  && matchesSearch(
    t('shell.settings.shortcutsTitle'),
    t('shell.settings.scPalette'),
    t('shell.settings.scSettings'),
    'shortcut',
    'keyboard',
    'ctrl',
    'esc',
  ),
)

const showDiagnostics = computed(() =>
  props.mode === 'diagnostics'
  && matchesSearch(
    t('shell.diagTitle'),
    t('shell.settings.tokensTitle'),
    t('shell.diagExtensions'),
    'kernel',
    'diagnostics',
    'extension',
    'token',
    'error',
  ),
)
</script>

<template>
  <div v-if="showLanguage || showPreferences || showShortcuts || showDiagnostics" class="dk-settings-stack">
    <!-- Language & Region -->
    <DkSettingGroup
      v-if="showLanguage"
      icon="globe"
      :title="t('shell.settings.langGroupTitle')"
      :description="t('shell.settings.langGroupDesc')"
    >
      <DkSettingRow layout="stacked" :title="t('i18n.switchLanguage')">
        <div class="dk-lang-grid" role="radiogroup" :aria-label="t('i18n.switchLanguage')">
          <DkOptionCard
            v-for="card in localeCards"
            :key="card.value"
            name="settings-locale"
            :value="card.value"
            icon="globe"
            :title="card.title"
            :description="card.description"
            :model-value="String(visualSettings.locale)"
            @update:model-value="loc => emit('saveVisual', { locale: loc })"
          />
        </div>
      </DkSettingRow>

      <DkSettingRow
        :title="t('shell.appearance.timezone')"
        control-width="md"
      >
        <div class="dk-tz-controls">
          <DkSelect
            :label="t('shell.appearance.timezone')"
            :options="timezoneOptions"
            :model-value="visualSettings.timezone"
            @update:model-value="zone => emit('saveVisual', { timezone: zone })"
          />
          <DkButton
            v-if="visualSettings.timezone !== deviceTimezone"
            variant="text"
            size="sm"
            @click="emit('saveVisual', { timezone: deviceTimezone })"
          >
            {{ t('shell.appearance.useDeviceTimezone', { timezone: deviceTimezone }) }}
          </DkButton>
        </div>
      </DkSettingRow>

      <DkSettingRow :title="t('shell.appearance.unitSystem')">
        <DkSegmentedControl
          name="appearance-units"
          hide-label
          :label="t('shell.appearance.unitSystem')"
          :options="unitOptions"
          :model-value="visualSettings.unitSystem"
          @update:model-value="unit => emit('saveVisual', { unitSystem: unit as UserVisualSettings['unitSystem'] })"
        />
      </DkSettingRow>
    </DkSettingGroup>

    <!-- Preferences & Data -->
    <DkSettingGroup
      v-if="showPreferences"
      icon="sliders"
      :title="t('shell.settings.prefGroupTitle')"
      :description="t('shell.settings.prefGroupDesc')"
    >
      <DkSettingRow
        :title="t('shell.appearance.dataSaverMode')"
        :description="t('shell.settings.dataSaverDesc')"
      >
        <DkSwitch
          :aria-label="t('shell.appearance.dataSaverMode')"
          :model-value="visualSettings.dataSaverMode"
          @update:model-value="val => emit('saveVisual', { dataSaverMode: val })"
        />
      </DkSettingRow>

      <DkSettingRow
        :title="t('shell.settings.defaultPageSizeLabel')"
        :description="t('shell.settings.defaultPageSizeDesc')"
      >
        <DkSegmentedControl
          name="settings-default-page-size"
          hide-label
          :label="t('shell.settings.defaultPageSizeLabel')"
          :options="pageSizeOptions"
          :model-value="String(wbPrefs.defaultPageSize)"
          @update:model-value="val => emit('saveWorkbench', { defaultPageSize: Number(val) as DefaultPageSizePreset })"
        />
      </DkSettingRow>

      <DkSettingRow
        :title="t('shell.settings.clearTableSizesLabel')"
        :description="t('shell.settings.clearTableSizesDesc', { count: rememberedTableCount })"
      >
        <DkButton
          variant="tonal"
          size="sm"
          icon="rotate-ccw"
          :disabled="rememberedTableCount === 0"
          @click="emit('saveWorkbench', { clearTablePageSizes: true })"
        >
          {{ t('shell.settings.clearTableSizesBtn') }}
        </DkButton>
      </DkSettingRow>

      <DkSettingRow
        :title="t('shell.settings.resetAllLabel')"
        :description="t('shell.settings.resetAllDesc')"
      >
        <DkButton
          variant="tonal"
          size="sm"
          icon="rotate-ccw"
          @click="emit('resetAll')"
        >
          {{ t('shell.appearance.resetDefaults') }}
        </DkButton>
      </DkSettingRow>
    </DkSettingGroup>

    <!-- Keyboard Shortcuts -->
    <DkSettingGroup
      v-if="showShortcuts"
      icon="keyboard"
      :title="t('shell.settings.shortcutsTitle')"
      :description="t('shell.settings.shortcutsDesc')"
    >
      <DkSettingRow
        v-for="row in shortcutRows"
        :key="row.id"
        :title="row.desc"
      >
        <span class="dk-kbd-combo">
          <DkKbd v-for="k in row.keys" :key="k">{{ k }}</DkKbd>
        </span>
      </DkSettingRow>
    </DkSettingGroup>

    <!-- Kernel Diagnostics & Design System Token Inspector -->
    <template v-if="showDiagnostics">
      <DkSettingGroup
        icon="sparkles"
        :title="t('shell.settings.tokensTitle')"
        :description="t('shell.settings.tokensDesc')"
      >
        <DkKeyValue :items="activeTokenItems" :columns="2" />
      </DkSettingGroup>

      <DkSettingGroup
        icon="activity"
        :title="t('shell.diagTitle')"
        :description="t('shell.diagDesc')"
      >
        <template #badge>
          <DkBadge tone="primary" size="sm">{{ snapshot.hostProfile }}</DkBadge>
          <DkBadge :tone="snapshot.state === 'ready' ? 'success' : 'warning'" size="sm">
            {{ snapshot.state }}
          </DkBadge>
        </template>
        <template #actions>
          <DkButton
            v-if="diagTab === 'errors' && recentErrors.length > 0"
            variant="tonal"
            size="sm"
            icon="trash"
            @click="clearErrors"
          >
            {{ t('shell.diagClearErrors') }}
          </DkButton>
        </template>

        <DkTabs
          v-model="diagTab"
          :items="diagTabs"
          :label="t('shell.diagTitle')"
        />

        <div class="dk-diag-stage">
          <DkStageTransition :stage-key="diagTab" :order="['extensions', 'slots', 'errors']">
            <div v-if="diagTab === 'extensions'" class="dk-diag-list">
              <DkTonalRow
                v-for="ext in snapshot.extensions"
                :key="ext.id"
                :label="`${ext.id} (${ext.version})`"
                :description="ext.errorSummary || ext.provides.join(', ') || '—'"
                icon="layers"
              >
                <DkBadge :tone="ext.state === 'ready' ? 'success' : ext.state === 'degraded' ? 'danger' : 'neutral'" size="sm">
                  {{ ext.state }}
                </DkBadge>
              </DkTonalRow>
            </div>

            <div v-else-if="diagTab === 'slots'" class="dk-diag-list">
              <DkTonalRow
                v-for="pt in snapshot.extensionPoints"
                :key="pt.id"
                :label="pt.id"
                :description="pt.owner"
                icon="zap"
              >
                <DkBadge tone="info" size="sm">{{ pt.contributionCount }}</DkBadge>
              </DkTonalRow>
            </div>

            <div v-else class="dk-diag-list">
              <div v-if="recentErrors.length === 0" class="dk-diag-empty">
                <DkText tone="muted">{{ t('shell.diagNoErrors') }}</DkText>
              </div>
              <DkTonalRow
                v-for="(err, idx) in recentErrors"
                :key="`${err.timestamp}-${idx}`"
                :label="`[${err.status}] ${err.method} ${err.path}`"
                :description="`${err.code || 'request_error'} · ${err.timestamp.slice(11, 19)}`"
                icon="shield-alert"
              >
                <DkBadge tone="danger" size="sm">{{ err.status }}</DkBadge>
              </DkTonalRow>
            </div>
          </DkStageTransition>
        </div>
      </DkSettingGroup>
    </template>
  </div>
</template>

<style scoped>
.dk-settings-stack {
  display: flex;
  flex-direction: column;
  gap: var(--dk-layout-gap, 18px);
}

.dk-lang-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}

.dk-tz-controls {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 6px;
}

.dk-kbd-combo {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.dk-diag-stage {
  margin-block-start: 12px;
}

.dk-diag-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.dk-diag-empty {
  padding: 24px;
  text-align: center;
}

@media (max-width: 680px) {
  .dk-lang-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
