<script setup lang="ts">
import { computed } from 'vue'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkButton,
  DkElevatedCard,
  DkGrid,
  DkSettingGroup,
  DkSwitch,
  DkText,
} from '~/ui'
import type { ConfigResponse } from '../api/configApi.ts'

const props = defineProps<{
  draft: ConfigResponse['config']
}>()

const emit = defineEmits<{
  toggleWebServices: [enabled: boolean]
  openSection: [section: 'tls' | 'web_services' | 'website' | 'ports']
}>()

const { t } = useConsoleI18n()

const domain = computed(() => props.draft.node.domain?.trim() || '')
const realityDomain = computed(() => props.draft.node.reality_domain?.trim() || '')
const httpsPort = computed(() => props.draft.ports?.https ?? 443)
const portSuffix = computed(() => (httpsPort.value === 443 ? '' : `:${httpsPort.value}`))

const webServicesEnabled = computed(() => Boolean(props.draft.web_services?.enabled))
const librespeedPort = computed(() => props.draft.web_services?.librespeed_port ?? 8989)
const openlistPort = computed(() => props.draft.web_services?.openlist_port ?? 5244)
const downloadSizeMib = computed(() => props.draft.web_services?.download_size_mib ?? 256)

const nginxUrl = computed(() => (domain.value ? `https://${domain.value}${portSuffix.value}/` : null))
const networkLabUrl = computed(() => (domain.value ? `https://${domain.value}${portSuffix.value}/` : null))
const librespeedUrl = computed(() => (domain.value ? `https://${domain.value}${portSuffix.value}/librespeed/` : null))
const openlistUrl = computed(() => (realityDomain.value ? `https://${realityDomain.value}${portSuffix.value}/` : null))

function openExternal(url: string | null) {
  if (!url) return
  window.open(url, '_blank', 'noopener,noreferrer')
}
</script>

<template>
  <DkSettingGroup
    icon="globe"
    :title="t('config.webOverview.title')"
    :description="t('config.webOverview.description')"
  >
    <template #badge>
      <DkBadge :tone="webServicesEnabled ? 'success' : 'neutral'" size="sm">
        {{ webServicesEnabled ? t('config.common.enabled') : t('config.common.disabled') }}
      </DkBadge>
    </template>

    <template #actions>
      <div class="nc-web-header-controls">
        <label class="nc-web-toggle">
          <span>{{ t('config.webOverview.masterToggleLabel') }}</span>
          <DkSwitch
            :model-value="webServicesEnabled"
            :aria-label="t('config.webOverview.masterToggleLabel')"
            @update:model-value="v => emit('toggleWebServices', Boolean(v))"
          />
        </label>
        <DkButton
          variant="tonal"
          size="sm"
          icon="sliders"
          @click="emit('openSection', 'web_services')"
        >
          {{ t('config.webOverview.advancedSettingsAction') }}
        </DkButton>
      </div>
    </template>

    <DkGrid :cols="2" gap="md">
      <!-- 1. Nginx 443 Front Door -->
      <DkElevatedCard>
        <div class="nc-svc-card__head">
          <div class="nc-svc-card__title">
            <h3>{{ t('config.webOverview.nginxTitle') }}</h3>
            <DkBadge tone="success" size="sm">
              :{{ httpsPort }}
            </DkBadge>
          </div>
          <div class="nc-svc-card__badges">
            <DkBadge v-if="draft.tls?.http2" tone="info" size="sm">H2</DkBadge>
            <DkBadge v-if="draft.tls?.http3" tone="primary" size="sm">H3 / QUIC</DkBadge>
          </div>
        </div>
        <p class="nc-svc-card__desc">{{ t('config.webOverview.nginxDesc') }}</p>
        <div class="nc-svc-card__meta">
          <DkText as="code" variant="mono" tone="muted">
            {{ nginxUrl || t('config.webOverview.domainNotSet') }}
          </DkText>
        </div>
        <div class="nc-svc-card__foot">
          <DkButton variant="text" size="sm" icon="lock" @click="emit('openSection', 'tls')">
            {{ t('config.webOverview.configureTlsAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="external-link"
            :disabled="!nginxUrl"
            @click="openExternal(nginxUrl)"
          >
            {{ t('config.webOverview.openAction') }}
          </DkButton>
        </div>
      </DkElevatedCard>

      <!-- 2. Network Lab Landing Page -->
      <DkElevatedCard>
        <div class="nc-svc-card__head">
          <div class="nc-svc-card__title">
            <h3>{{ t('config.webOverview.networkLabTitle') }}</h3>
            <DkBadge :tone="webServicesEnabled ? 'success' : 'neutral'" size="sm">
              {{ webServicesEnabled ? t('config.common.enabled') : t('config.common.disabled') }}
            </DkBadge>
          </div>
          <DkBadge tone="neutral" size="sm">
            {{ downloadSizeMib }} MiB
          </DkBadge>
        </div>
        <p class="nc-svc-card__desc">{{ t('config.webOverview.networkLabDesc') }}</p>
        <div class="nc-svc-card__meta">
          <DkText as="code" variant="mono" tone="muted">
            {{ networkLabUrl ? `${networkLabUrl} · /downloads/test.bin` : t('config.webOverview.domainNotSet') }}
          </DkText>
        </div>
        <div class="nc-svc-card__foot">
          <DkButton variant="text" size="sm" icon="layout-grid" @click="emit('openSection', 'website')">
            {{ t('config.webOverview.configureSiteAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="external-link"
            :disabled="!networkLabUrl || !webServicesEnabled"
            @click="openExternal(networkLabUrl)"
          >
            {{ t('config.webOverview.openAction') }}
          </DkButton>
        </div>
      </DkElevatedCard>

      <!-- 3. LibreSpeed -->
      <DkElevatedCard>
        <div class="nc-svc-card__head">
          <div class="nc-svc-card__title">
            <h3>{{ t('config.webOverview.librespeedTitle') }}</h3>
            <DkBadge :tone="webServicesEnabled ? 'success' : 'neutral'" size="sm">
              {{ webServicesEnabled ? t('config.common.enabled') : t('config.common.disabled') }}
            </DkBadge>
          </div>
          <DkBadge tone="info" size="sm">127.0.0.1:{{ librespeedPort }}</DkBadge>
        </div>
        <p class="nc-svc-card__desc">{{ t('config.webOverview.librespeedDesc') }}</p>
        <div class="nc-svc-card__meta">
          <DkText as="code" variant="mono" tone="muted">
            {{ librespeedUrl || t('config.webOverview.domainNotSet') }}
          </DkText>
        </div>
        <div class="nc-svc-card__foot">
          <DkButton variant="text" size="sm" icon="sliders" @click="emit('openSection', 'web_services')">
            {{ t('config.webOverview.configurePortAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="external-link"
            :disabled="!librespeedUrl || !webServicesEnabled"
            @click="openExternal(librespeedUrl)"
          >
            {{ t('config.webOverview.openAction') }}
          </DkButton>
        </div>
      </DkElevatedCard>

      <!-- 4. OpenList -->
      <DkElevatedCard>
        <div class="nc-svc-card__head">
          <div class="nc-svc-card__title">
            <h3>{{ t('config.webOverview.openlistTitle') }}</h3>
            <DkBadge :tone="webServicesEnabled ? 'success' : 'neutral'" size="sm">
              {{ webServicesEnabled ? t('config.common.enabled') : t('config.common.disabled') }}
            </DkBadge>
          </div>
          <DkBadge tone="info" size="sm">127.0.0.1:{{ openlistPort }}</DkBadge>
        </div>
        <p class="nc-svc-card__desc">{{ t('config.webOverview.openlistDesc') }}</p>
        <div class="nc-svc-card__meta">
          <DkText as="code" variant="mono" tone="muted">
            {{ openlistUrl || t('config.webOverview.realityDomainNotSet') }}
          </DkText>
        </div>
        <div class="nc-svc-card__foot">
          <DkButton variant="text" size="sm" icon="sliders" @click="emit('openSection', 'web_services')">
            {{ t('config.webOverview.configurePortAction') }}
          </DkButton>
          <DkButton
            variant="tonal"
            size="sm"
            icon="external-link"
            :disabled="!openlistUrl || !webServicesEnabled"
            @click="openExternal(openlistUrl)"
          >
            {{ t('config.webOverview.openAction') }}
          </DkButton>
        </div>
      </DkElevatedCard>
    </DkGrid>
  </DkSettingGroup>
</template>

<style scoped>
.nc-web-header-controls {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.nc-web-toggle {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface);
  cursor: pointer;
}

.nc-svc-card__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.nc-svc-card__title {
  display: flex;
  align-items: center;
  gap: 8px;
}

.nc-svc-card__title h3 {
  margin: 0;
  font-size: var(--dk-text-md);
  font-weight: var(--dk-weight-semibold);
}

.nc-svc-card__badges {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.nc-svc-card__desc {
  margin: 8px 0 10px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
  line-height: 1.5;
}

.nc-svc-card__meta {
  padding: 6px 10px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-surface-container-low);
  overflow-x: auto;
}

.nc-svc-card__foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--md-sys-color-outline-variant);
}
</style>
