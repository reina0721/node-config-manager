<script setup lang="ts">
import { getApiDiagnostics } from '~/sdk'
import { useAuth } from '~/platform/auth'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkElevatedCard,
  DkKeyValue,
  DkSegmentedControl,
  DkSettingGroup,
  DkSettingRow,
  DkSwitch,
  DkWorkPage,
  PRESET_THEME_SEEDS,
} from '~/ui'
import { computed } from 'vue'
import { useConsoleKernel } from '../../registry.ts'

const auth = useAuth()
const { t } = useConsoleI18n()
const { getDiagnostics } = useConsoleKernel()

const diag = computed(() => getDiagnostics())
const apiDiag = computed(() => getApiDiagnostics())
const themeModes = computed(() => [
  { value: 'system', label: t('shell.settings.modeSystem') },
  { value: 'light', label: t('shell.settings.modeLight') },
  { value: 'dark', label: t('shell.settings.modeDark') },
])
const seedOptions = PRESET_THEME_SEEDS.map(s => ({ value: s.hex, label: s.hex }))
</script>

<template>
  <DkWorkPage :title="t('shell.settings.title')" :description="t('shell.settings.description')">
    <DkElevatedCard>
      <DkSettingGroup :title="t('shell.settings.appearanceGroup')">
        <DkSettingRow :title="t('shell.settings.themeMode')">
          <DkSegmentedControl
            :model-value="auth.visualSettings.value.themeType"
            :options="themeModes"
            @update:model-value="v => auth.updateVisualSettings({ themeType: v as 'system' | 'light' | 'dark' })"
          />
        </DkSettingRow>
        <DkSettingRow :title="t('shell.settings.accentSeed')">
          <DkSegmentedControl
            :model-value="auth.visualSettings.value.themeColor"
            :options="seedOptions.slice(0, 4)"
            @update:model-value="v => auth.updateVisualSettings({ themeColor: v })"
          />
        </DkSettingRow>
        <DkSettingRow :title="t('shell.settings.coloredSidebar')">
          <DkSwitch
            :model-value="auth.visualSettings.value.coloredSidebar"
            :aria-label="t('shell.settings.coloredSidebar')"
            @update:model-value="v => auth.updateVisualSettings({ coloredSidebar: v })"
          />
        </DkSettingRow>
        <DkSettingRow :title="t('shell.settings.reducedMotion')">
          <DkSwitch
            :model-value="auth.visualSettings.value.reducedMotion"
            :aria-label="t('shell.settings.reducedMotion')"
            @update:model-value="v => auth.updateVisualSettings({ reducedMotion: v })"
          />
        </DkSettingRow>
      </DkSettingGroup>
    </DkElevatedCard>

    <DkElevatedCard>
      <DkSettingGroup :title="t('shell.settings.diagnosticsGroup')">
        <DkKeyValue
          :items="[
            { key: 'state', label: t('shell.settings.registryState'), value: diag.state },
            { key: 'domains', label: t('shell.settings.loadedDomains'), value: String(diag.extensions.length) },
            { key: 'errors', label: t('shell.settings.recentErrors'), value: String(apiDiag.length) },
          ]"
        />
        <div class="nc-diag-badges">
          <DkBadge
            v-for="ext in diag.extensions"
            :key="ext.id"
            :tone="ext.state === 'ready' ? 'success' : 'warning'"
          >
            {{ ext.id }} ({{ ext.state }})
          </DkBadge>
        </div>
      </DkSettingGroup>
    </DkElevatedCard>
  </DkWorkPage>
</template>

<style scoped>
.nc-diag-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}
</style>
