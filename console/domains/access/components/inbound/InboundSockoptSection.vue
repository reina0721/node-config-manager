<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkButton,
  DkCollapse,
  DkField,
  DkSection,
  DkSegmentedControl,
  DkSelect,
  DkSwitch,
  type DkSegmentOption,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import { hasSockoptValues, type SockoptDraft } from './inboundFormModel.ts'

const sockopt = defineModel<SockoptDraft>({ required: true })

const { t } = useConsoleI18n()
const expanded = ref(false)

watch(
  () => sockopt.value,
  (next) => {
    expanded.value = hasSockoptValues(next)
  },
  { immediate: true },
)

const tproxyOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.common.off') },
  { value: 'redirect', label: 'redirect' },
  { value: 'tproxy', label: 'tproxy' },
])

const domainStrategyOptions: DkSelectOption[] = [
  { value: '', label: 'AsIs' },
  { value: 'UseIP', label: 'UseIP' },
  { value: 'UseIPv4', label: 'UseIPv4' },
  { value: 'UseIPv6', label: 'UseIPv6' },
  { value: 'UseIPv4v6', label: 'UseIPv4v6' },
  { value: 'UseIPv6v4', label: 'UseIPv6v4' },
]

type RealIpPreset = 'off' | 'cloudflare' | 'proxy'

const CLOUDFLARE_XFF_PRESET = 'CF-Connecting-IP, X-Forwarded-For'

const realIpPresetOptions = computed<DkSegmentOption[]>(() => [
  { value: 'off', label: t('access.inbounds.sockoptRealIpOff') },
  { value: 'cloudflare', label: t('access.inbounds.sockoptRealIpCloudflare') },
  { value: 'proxy', label: t('access.inbounds.sockoptRealIpProxy') },
])

const activeRealIpPreset = computed<RealIpPreset>(() => {
  if (sockopt.value.accept_proxy_protocol) return 'proxy'
  if (sockopt.value.trusted_x_forwarded_for.trim().length > 0) return 'cloudflare'
  return 'off'
})

function onRealIpPresetChange(next: string) {
  const preset = next as RealIpPreset
  if (preset === 'off') {
    sockopt.value.trusted_x_forwarded_for = ''
    sockopt.value.accept_proxy_protocol = false
  } else if (preset === 'cloudflare') {
    sockopt.value.trusted_x_forwarded_for = CLOUDFLARE_XFF_PRESET
    sockopt.value.accept_proxy_protocol = false
  } else if (preset === 'proxy') {
    sockopt.value.trusted_x_forwarded_for = ''
    sockopt.value.accept_proxy_protocol = true
  }
}

const congestionOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.common.default') },
  { value: 'bbr', label: 'bbr' },
  { value: 'cubic', label: 'cubic' },
  { value: 'reno', label: 'reno' },
])
</script>

<template>
  <DkSection
    :title="t('access.inbounds.sockoptTitle')"
    :description="t('access.inbounds.sockoptDesc')"
    surface="low"
    padding="sm"
  >
    <template #actions>
      <DkButton
        variant="text"
        size="sm"
        :icon="expanded ? 'chevron-up' : 'chevron-down'"
        @click="expanded = !expanded"
      >
        {{ expanded ? t('access.inbounds.collapseSection') : t('access.inbounds.expandSection') }}
      </DkButton>
    </template>

    <DkCollapse :open="expanded">
      <div class="nc-sub-pane">
        <DkSegmentedControl
          :model-value="activeRealIpPreset"
          :label="t('access.inbounds.sockoptRealIpLabel')"
          :options="realIpPresetOptions"
          @update:model-value="onRealIpPresetChange"
        />

        <div class="nc-grid-2">
          <DkField
            v-model="sockopt.mark"
            type="number"
            :label="t('access.inbounds.sockoptMarkLabel')"
            placeholder="0"
          />
          <DkSelect
            v-model="sockopt.tproxy"
            :label="t('access.inbounds.sockoptTproxyLabel')"
            :options="tproxyOptions"
          />
          <DkSelect
            v-model="sockopt.domain_strategy"
            :label="t('access.inbounds.sockoptDomainStrategyLabel')"
            :options="domainStrategyOptions"
          />
          <DkField
            v-model="sockopt.dialer_proxy"
            :label="t('access.inbounds.sockoptDialerProxyLabel')"
            placeholder="tag"
          />
          <DkSelect
            v-model="sockopt.tcp_congestion"
            :label="t('access.inbounds.sockoptTcpCongestionLabel')"
            :options="congestionOptions"
          />
          <DkField
            v-model="sockopt.interface"
            :label="t('access.inbounds.sockoptInterfaceLabel')"
            placeholder="eth0"
          />
          <DkField
            v-model="sockopt.tcp_keep_alive_interval"
            type="number"
            :label="t('access.inbounds.sockoptTcpKeepAliveIntervalLabel')"
            placeholder="0"
          />
          <DkField
            v-model="sockopt.tcp_keep_alive_idle"
            type="number"
            :label="t('access.inbounds.sockoptTcpKeepAliveIdleLabel')"
            placeholder="300"
          />
          <DkField
            v-model="sockopt.tcp_window_clamp"
            type="number"
            :label="t('access.inbounds.sockoptTcpWindowClampLabel')"
            placeholder="600"
          />
          <DkField
            v-model="sockopt.tcp_max_seg"
            type="number"
            :label="t('access.inbounds.sockoptTcpMaxSegLabel')"
            placeholder="1440"
          />
          <DkField
            v-model="sockopt.tcp_user_timeout"
            type="number"
            :label="t('access.inbounds.sockoptTcpUserTimeoutLabel')"
            placeholder="10000"
          />
        </div>

        <DkField
          v-model="sockopt.trusted_x_forwarded_for"
          :label="t('access.inbounds.sockoptTrustedXffLabel')"
          placeholder="CF-Connecting-IP, X-Forwarded-For"
        />

        <div class="nc-grid-2">
          <DkSwitch
            v-model="sockopt.tcp_fast_open"
            justify="between"
            :label="t('access.inbounds.sockoptTcpFastOpenLabel')"
          />
          <DkSwitch
            v-model="sockopt.accept_proxy_protocol"
            justify="between"
            :label="t('access.inbounds.acceptProxyProtocolLabel')"
          />
          <DkSwitch
            v-model="sockopt.tcp_mptcp"
            justify="between"
            :label="t('access.inbounds.sockoptTcpMptcpLabel')"
          />
          <DkSwitch
            v-model="sockopt.v6only"
            justify="between"
            :label="t('access.inbounds.sockoptV6onlyLabel')"
          />
          <DkSwitch
            v-model="sockopt.penetrate"
            justify="between"
            :label="t('access.inbounds.sockoptPenetrateLabel')"
          />
        </div>
      </div>
    </DkCollapse>
  </DkSection>
</template>

<style scoped>
.nc-sub-pane {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding-top: 6px;
}
.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 10px;
}
</style>
