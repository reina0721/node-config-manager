<script setup lang="ts">
import type {
  CornerRadiusPreset,
  UserVisualSettings,
  WorkbenchDevicePreferences,
} from '~/sdk'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkButton,
  DkField,
  DkIcon,
  DkIconButton,
  DkMeter,
  DkOptionCard,
  DkSettingGroup,
  DkSettingRow,
  DkSwitch,
  PRESET_THEME_SEEDS,
  normalizeHexColor,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import ThemeMiniIllustration from './ThemeMiniIllustration.vue'

const props = defineProps<{
  visualSettings: UserVisualSettings
  wbPrefs: WorkbenchDevicePreferences
  filterQuery?: string
}>()

const emit = defineEmits<{
  saveVisual: [patch: Partial<UserVisualSettings>]
  saveWorkbench: [patch: Partial<WorkbenchDevicePreferences>]
}>()

const { t } = useConsoleI18n()

const previewPlaying = ref(true)
const previewProgress = ref(38)

function bumpPreviewProgress() {
  previewProgress.value = previewProgress.value >= 88 ? 24 : previewProgress.value + 22
}

const currentColor = computed(() =>
  normalizeHexColor(props.visualSettings.themeColorCustom || props.visualSettings.themeColor).toLowerCase(),
)

const matchedPresetId = computed(() => {
  if (props.visualSettings.themeColorCustom) return 'custom'
  const found = PRESET_THEME_SEEDS.find(s => s.hex.toLowerCase() === currentColor.value)
  return found ? found.id : 'custom'
})

const draft = ref(currentColor.value)
const invalidColor = computed(() => !/^#[0-9a-f]{6}$/i.test(draft.value.trim()))
const changedColor = computed(() => draft.value.trim().toLowerCase() !== currentColor.value)
const previewSwatchColor = computed(() =>
  !invalidColor.value ? draft.value.trim().toLowerCase() : currentColor.value,
)

watch(currentColor, (next) => {
  draft.value = next
})

const themeModes = computed(() => [
  { value: 'light' as const, label: t('shell.appearance.light') },
  { value: 'dark' as const, label: t('shell.appearance.dark') },
  { value: 'system' as const, label: t('shell.appearance.system') },
])

const activeRadiusPreset = computed<CornerRadiusPreset>(() =>
  props.visualSettings.sharpAppearanceMode ? 'sharp' : props.wbPrefs.radiusPreset,
)

const radiusCards = computed(() => [
  { value: 'sharp' as const, label: t('shell.settings.radiusSharp'), radiusPx: '0px' },
  { value: 'subtle' as const, label: t('shell.settings.radiusSubtle'), radiusPx: '6px' },
  { value: 'default' as const, label: t('shell.settings.radiusDefault'), radiusPx: '12px' },
  { value: 'soft' as const, label: t('shell.settings.radiusSoft'), radiusPx: '18px' },
])

function selectPaletteCard(id: string) {
  if (id === 'custom') {
    if (!props.visualSettings.themeColorCustom) {
      emit('saveVisual', { themeColorCustom: currentColor.value })
    }
    return
  }
  const seed = PRESET_THEME_SEEDS.find(s => s.id === id)
  if (seed) {
    draft.value = seed.hex
    emit('saveVisual', { themeColor: seed.hex, themeColorCustom: '' })
  }
}

function onNativeColorInput(ev: Event) {
  const target = ev.target as HTMLInputElement | null
  if (!target?.value) return
  draft.value = target.value.toLowerCase()
  emit('saveVisual', { themeColorCustom: draft.value })
}

function applyCustomColor() {
  if (changedColor.value && !invalidColor.value) {
    emit('saveVisual', { themeColorCustom: draft.value.trim().toLowerCase() })
  }
}

function selectRadius(preset: string) {
  const next = preset as CornerRadiusPreset
  emit('saveWorkbench', { radiusPreset: next })
  if (next === 'sharp' && !props.visualSettings.sharpAppearanceMode) {
    emit('saveVisual', { sharpAppearanceMode: true })
  } else if (next !== 'sharp' && props.visualSettings.sharpAppearanceMode) {
    emit('saveVisual', { sharpAppearanceMode: false })
  }
}

function matchesSearch(...terms: string[]): boolean {
  const q = (props.filterQuery ?? '').trim().toLowerCase()
  if (!q) return true
  return terms.some(term => term.toLowerCase().includes(q))
}

const showThemeGroup = computed(() =>
  matchesSearch(
    t('shell.appearance.mode'),
    t('shell.appearance.light'),
    t('shell.appearance.dark'),
    t('shell.appearance.system'),
    'theme',
    'dark',
    'light',
  ),
)

const showPaletteGroup = computed(() =>
  matchesSearch(
    t('shell.themePalette'),
    t('shell.appearance.customColor'),
    t('shell.settings.customCardTitle'),
    'color',
    'palette',
    'oklab',
    ...PRESET_THEME_SEEDS.map(s => t(`shell.appearance.palette.${s.id}`)),
  ),
)

const showSurfaceGroup = computed(() =>
  matchesSearch(
    t('shell.settings.surfaceGroupTitle'),
    t('shell.appearance.coloredSidebar'),
    t('shell.appearance.flatAppearanceMode'),
    t('shell.appearance.sharpAppearanceMode'),
    t('shell.settings.radiusLabel'),
    'radius',
    'sidebar',
    'flat',
    'sharp',
  ),
)
</script>

<template>
  <div v-if="showThemeGroup || showPaletteGroup || showSurfaceGroup" class="dk-settings-stack">
    <!-- 1. Theme Mode & Live Interactive Preview Strip (KIRAKIRA style) -->
    <DkSettingGroup
      v-if="showThemeGroup"
      icon="sun"
      :title="t('shell.appearance.mode')"
      :description="t('shell.settings.preview.hint')"
    >
      <div class="dk-live-strip">
        <DkIconButton
          :icon="previewPlaying ? 'pause' : 'play'"
          size="sm"
          :label="t('shell.settings.preview.title')"
          @click="previewPlaying = !previewPlaying"
        />
        <div class="dk-live-strip__meter">
          <DkMeter :value="previewProgress" :max="100" tone="primary" />
        </div>
        <span class="dk-live-strip__time">00:{{ String(previewProgress).padStart(2, '0') }} / 01:40</span>
        <DkButton size="sm" variant="filled" icon="sparkles" @click="bumpPreviewProgress">
          {{ t('shell.settings.preview.primaryBtn') }}
        </DkButton>
        <DkButton size="sm" variant="tonal" @click="bumpPreviewProgress">
          {{ t('shell.settings.preview.tonalBtn') }}
        </DkButton>
        <DkBadge tone="primary" size="sm">{{ t('shell.settings.preview.statusTag') }}</DkBadge>
      </div>

      <div
        class="dk-theme-grid"
        role="radiogroup"
        :aria-label="t('shell.appearance.mode')"
      >
        <DkOptionCard
          v-for="item in themeModes"
          :key="item.value"
          variant="media"
          name="appearance-theme"
          :ripple="false"
          :value="item.value"
          :title="item.label"
          :model-value="visualSettings.themeType"
          @update:model-value="mode => emit('saveVisual', { themeType: mode as UserVisualSettings['themeType'] })"
        >
          <template #media>
            <ThemeMiniIllustration :mode="item.value" />
          </template>
        </DkOptionCard>
      </div>
    </DkSettingGroup>

    <!-- 2. Accent Palette Visual Cards + Custom Make-It-Yours Studio -->
    <DkSettingGroup
      v-if="showPaletteGroup"
      icon="palette"
      :title="t('shell.themePalette')"
    >
      <div
        class="dk-palette-grid"
        role="radiogroup"
        :aria-label="t('shell.themePalette')"
      >
        <DkOptionCard
          v-for="seed in PRESET_THEME_SEEDS"
          :key="seed.id"
          variant="media"
          name="appearance-palette"
          :value="seed.id"
          :title="t(`shell.appearance.palette.${seed.id}`)"
          :model-value="matchedPresetId"
          @update:model-value="selectPaletteCard"
        >
          <template #media>
            <span
              class="dk-palette-art"
              :style="{
                '--seed-hex': seed.hex,
                '--seed-glow': seed.glow,
                '--seed-aura': seed.aura,
              }"
            >
              <span class="dk-palette-art__orb dk-palette-art__orb--one" aria-hidden="true" />
              <span class="dk-palette-art__orb dk-palette-art__orb--two" aria-hidden="true" />
              <span class="dk-palette-art__copy">
                <strong class="dk-palette-art__title">{{ t(`shell.appearance.palette.${seed.id}`) }}</strong>
                <small class="dk-palette-art__sub">{{ t(`shell.settings.paletteSub.${seed.id}`) }}</small>
              </span>
              <span class="dk-palette-art__disc" aria-hidden="true">
                <DkIcon name="palette" :size="14" />
              </span>
            </span>
          </template>
        </DkOptionCard>

        <DkOptionCard
          variant="media"
          name="appearance-palette"
          value="custom"
          :title="t('shell.settings.customCardTitle')"
          :model-value="matchedPresetId"
          @update:model-value="selectPaletteCard"
        >
          <template #media>
            <span
              class="dk-palette-art dk-palette-art--custom"
              :style="{ '--custom-hex': previewSwatchColor }"
            >
              <span class="dk-palette-art__copy">
                <strong class="dk-palette-art__title">{{ t('shell.settings.customCardTitle') }}</strong>
                <small class="dk-palette-art__sub">{{ t('shell.settings.customCardSub') }}</small>
              </span>
              <span class="dk-palette-art__disc dk-palette-art__disc--custom" aria-hidden="true">
                <DkIcon name="sparkles" :size="14" />
              </span>
            </span>
          </template>
        </DkOptionCard>
      </div>

      <div class="dk-custom-color-bar">
        <label class="dk-color-well" :title="t('shell.appearance.customColor')">
          <input
            type="color"
            class="dk-color-well__native"
            :value="previewSwatchColor"
            :aria-label="t('shell.themePalette')"
            @input="onNativeColorInput"
          />
          <span class="dk-color-well__swatch" :style="{ backgroundColor: previewSwatchColor }" aria-hidden="true" />
        </label>

        <div class="dk-custom-color-bar__field">
          <DkField
            v-model="draft"
            :label="t('shell.appearance.customColor')"
            placeholder="#f06e8e"
            :error="changedColor && invalidColor ? t('shell.appearance.invalidColor') : undefined"
            @enter="applyCustomColor"
          />
        </div>

        <DkButton
          size="md"
          variant="tonal"
          class="dk-custom-color-bar__apply"
          :disabled="invalidColor || !changedColor"
          @click="applyCustomColor"
        >
          {{ t('shell.appearance.applyColor') }}
        </DkButton>
      </div>
    </DkSettingGroup>

    <!-- 3. Surface Elevation, Sidebar Tint & Dynamic Corner Curvature -->
    <DkSettingGroup
      v-if="showSurfaceGroup"
      icon="layers"
      :title="t('shell.settings.surfaceGroupTitle')"
      :description="t('shell.settings.surfaceGroupDesc')"
    >
      <DkSettingRow
        layout="stacked"
        :title="t('shell.settings.radiusLabel')"
        :description="t('shell.settings.radiusDesc')"
      >
        <div
          class="dk-radius-grid"
          role="radiogroup"
          :aria-label="t('shell.settings.radiusLabel')"
        >
          <DkOptionCard
            v-for="item in radiusCards"
            :key="item.value"
            variant="media"
            name="appearance-radius"
            :value="item.value"
            :title="item.label"
            :model-value="activeRadiusPreset"
            @update:model-value="selectRadius"
          >
            <template #media>
              <span class="dk-radius-sample" aria-hidden="true">
                <span class="dk-radius-sample__corner" :style="{ borderStartStartRadius: item.radiusPx }" />
              </span>
            </template>
          </DkOptionCard>
        </div>
      </DkSettingRow>

      <DkSettingRow
        :title="t('shell.appearance.coloredSidebar')"
        :description="t('shell.settings.coloredSidebarDesc')"
      >
        <DkSwitch
          :aria-label="t('shell.appearance.coloredSidebar')"
          :model-value="visualSettings.coloredSidebar"
          @update:model-value="val => emit('saveVisual', { coloredSidebar: val })"
        />
      </DkSettingRow>

      <DkSettingRow
        :title="t('shell.appearance.flatAppearanceMode')"
        :description="t('shell.settings.flatAppearanceDesc')"
      >
        <DkSwitch
          :aria-label="t('shell.appearance.flatAppearanceMode')"
          :model-value="visualSettings.flatAppearanceMode"
          @update:model-value="val => emit('saveVisual', { flatAppearanceMode: val })"
        />
      </DkSettingRow>
    </DkSettingGroup>
  </div>
</template>

<style scoped>
.dk-settings-stack {
  display: flex;
  flex-direction: column;
  gap: var(--dk-layout-gap, 18px);
}

.dk-live-strip {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px 12px;
  padding: 10px 14px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-subtle);
  margin-block-end: 6px;
}

.dk-live-strip__meter {
  flex: 1 1 160px;
  min-inline-size: 120px;
}

.dk-live-strip__time {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
  font-variant-numeric: tabular-nums;
}

.dk-theme-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.dk-palette-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.dk-palette-art {
  position: relative;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  min-block-size: 104px;
  padding: 13px 14px;
  overflow: hidden;
  background:
    radial-gradient(circle at 86% 20%, color-mix(in srgb, var(--seed-hex) 26%, var(--seed-glow)) 0%, transparent 58%),
    linear-gradient(135deg, var(--seed-aura) 0%, var(--seed-glow) 100%);
}

:global(:root[data-theme='dark']) .dk-palette-art:not(.dk-palette-art--custom) {
  background:
    radial-gradient(circle at 85% 20%, color-mix(in srgb, var(--seed-hex) 42%, #1a1a22) 0%, transparent 60%),
    linear-gradient(
      135deg,
      color-mix(in srgb, var(--seed-hex) 20%, #1c1c22) 0%,
      color-mix(in srgb, var(--seed-hex) 34%, #141418) 100%
    );
}

.dk-palette-art__orb {
  position: absolute;
  border-radius: 999px;
  pointer-events: none;
}

.dk-palette-art__orb--one {
  width: 84px;
  height: 84px;
  inset-inline-end: -18px;
  inset-block-end: -22px;
  background: color-mix(in srgb, var(--seed-hex) 22%, transparent);
}

.dk-palette-art__orb--two {
  width: 44px;
  height: 44px;
  inset-inline-end: 26px;
  inset-block-start: 10px;
  background: color-mix(in srgb, var(--seed-hex) 14%, rgba(255, 255, 255, 0.45));
}

.dk-palette-art__copy {
  position: relative;
  z-index: 1;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.dk-palette-art__title {
  font-size: var(--dk-text-lg);
  font-weight: var(--dk-weight-bold);
  color: var(--seed-hex);
  letter-spacing: var(--dk-tracking-tight);
}

:global(:root[data-theme='dark']) .dk-palette-art:not(.dk-palette-art--custom) .dk-palette-art__title {
  color: color-mix(in srgb, var(--seed-hex) 76%, #ffffff);
}

.dk-palette-art__sub {
  font-size: var(--dk-text-xs);
  color: color-mix(in srgb, var(--seed-hex) 78%, #3f3f46);
}

:global(:root[data-theme='dark']) .dk-palette-art:not(.dk-palette-art--custom) .dk-palette-art__sub {
  color: color-mix(in srgb, var(--seed-hex) 58%, #e4e4e7);
}

.dk-palette-art__disc {
  position: relative;
  z-index: 1;
  display: inline-grid;
  place-items: center;
  width: 26px;
  height: 26px;
  border-radius: 999px;
  background: var(--seed-hex);
  color: #ffffff;
  box-shadow: 0 2px 8px color-mix(in srgb, var(--seed-hex) 36%, transparent);
}

.dk-palette-art--custom {
  background:
    radial-gradient(circle at 88% 22%, rgba(244, 114, 182, 0.55) 0%, transparent 52%),
    radial-gradient(circle at 15% 85%, rgba(56, 189, 248, 0.52) 0%, transparent 56%),
    linear-gradient(125deg, #dbeafe 0%, #ede9fe 48%, #fce7f3 100%);
}

:global(:root[data-theme='dark']) .dk-palette-art--custom {
  background:
    radial-gradient(circle at 88% 22%, rgba(244, 114, 182, 0.44) 0%, transparent 54%),
    radial-gradient(circle at 15% 85%, rgba(56, 189, 248, 0.4) 0%, transparent 56%),
    linear-gradient(125deg, #1e293b 0%, #2e1065 50%, #4c0519 100%);
}

.dk-palette-art--custom .dk-palette-art__title {
  color: #1e293b;
}

.dk-palette-art--custom .dk-palette-art__sub {
  color: #475569;
}

:global(:root[data-theme='dark']) .dk-palette-art--custom .dk-palette-art__title {
  color: #f8fafc;
}

:global(:root[data-theme='dark']) .dk-palette-art--custom .dk-palette-art__sub {
  color: #cbd5e1;
}

.dk-palette-art__disc--custom {
  background: var(--custom-hex, var(--md-sys-color-primary));
}

.dk-custom-color-bar {
  display: flex;
  align-items: flex-end;
  flex-wrap: wrap;
  gap: 10px 12px;
  margin-block-start: 14px;
  padding: 12px 14px;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-subtle);
}

.dk-color-well {
  position: relative;
  display: inline-grid;
  place-items: center;
  width: 38px;
  height: 38px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
  cursor: pointer;
  flex-shrink: 0;
}

.dk-color-well__native {
  position: absolute;
  inset: 0;
  opacity: 0;
  width: 100%;
  height: 100%;
  cursor: pointer;
}

.dk-color-well__swatch {
  width: 24px;
  height: 24px;
  border-radius: var(--dk-radius-sm);
  box-shadow: inset 0 0 0 1px rgba(15, 23, 42, 0.16);
}

.dk-custom-color-bar__field {
  flex: 1 1 200px;
  min-inline-size: 0;
}

.dk-radius-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.dk-radius-sample {
  display: flex;
  align-items: flex-end;
  justify-content: flex-end;
  block-size: 56px;
  padding-inline-start: 18px;
  padding-block-start: 14px;
  background: var(--dk-surface-inset);
}

.dk-radius-sample__corner {
  inline-size: 100%;
  block-size: 100%;
  background: var(--dk-surface-card);
  border-block-start: 2.5px solid var(--md-sys-color-primary);
  border-inline-start: 2.5px solid var(--md-sys-color-primary);
}

@media (max-width: 780px) {
  .dk-theme-grid,
  .dk-palette-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .dk-radius-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
</style>
