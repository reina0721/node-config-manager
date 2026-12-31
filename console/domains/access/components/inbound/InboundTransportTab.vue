<script setup lang="ts">
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBanner,
  DkButton,
  DkCollapse,
  DkField,
  DkSection,
  DkSelect,
  DkSwitch,
  type DkSelectOption,
} from '~/ui'
import { computed, ref, watch } from 'vue'
import type { CatalogueTransport, MkcpHeaderType } from '../../api/accessApi.ts'
import InboundSockoptSection from './InboundSockoptSection.vue'
import {
  hasRawHttpHeader,
  hasXmuxSettings,
  type InboundTransportDraft,
} from './inboundFormModel.ts'

const props = defineProps<{
  transport: CatalogueTransport
  transportOptions: DkSelectOption[]
  isSharedHttps: boolean
  allowUdsSocket: boolean
  needsPath: boolean
  supportsSockopt: boolean
}>()

const emit = defineEmits<{
  'update:transport': [value: string]
}>()

const draft = defineModel<InboundTransportDraft>('draft', { required: true })
const path = defineModel<string>('path', { required: true })
const xhttpMode = defineModel<string>('xhttpMode', { required: true })
const udsSocket = defineModel<string>('udsSocket', { required: true })

const { t } = useConsoleI18n()

const showRawHttpHeader = ref(false)
const showXmux = ref(false)

watch(
  () => draft.value,
  (next) => {
    showRawHttpHeader.value = hasRawHttpHeader(next)
    showXmux.value = hasXmuxSettings(next)
  },
  { immediate: true },
)

const isRaw = computed(() => props.transport === 'raw')
const isXhttp = computed(() => props.transport === 'xhttp')
const isWs = computed(() => props.transport === 'ws')
const isGrpc = computed(() => props.transport === 'grpc')
const isHttpupgrade = computed(() => props.transport === 'httpupgrade')
const isMkcp = computed(() => props.transport === 'mkcp')

const xhttpModeOptions: DkSelectOption[] = [
  { value: 'auto', label: 'auto' },
  { value: 'stream-one', label: 'stream-one' },
  { value: 'stream-up', label: 'stream-up' },
  { value: 'packet-up', label: 'packet-up' },
]

const mkcpHeaderTypeOptions = computed<DkSelectOption[]>(() => [
  { value: '', label: t('access.inbounds.optionNoneDefault') },
  { value: 'none', label: 'none' },
  { value: 'srtp', label: 'srtp' },
  { value: 'utp', label: 'utp' },
  { value: 'wechat-video', label: 'wechat-video' },
  { value: 'dtls', label: 'dtls' },
  { value: 'wireguard', label: 'wireguard' },
  { value: 'dns', label: 'dns' },
])
</script>

<template>
  <div class="nc-tab-pane">
    <div class="nc-grid-2">
      <DkSelect
        :model-value="transport"
        :label="t('access.inbounds.transportLabel')"
        :options="transportOptions"
        @update:model-value="v => emit('update:transport', v)"
      />
      <DkSelect
        v-if="isXhttp"
        v-model="xhttpMode"
        :label="t('access.inbounds.xhttpModeLabel')"
        :options="xhttpModeOptions"
      />
    </div>

    <DkField
      v-if="needsPath"
      v-model="path"
      :label="isSharedHttps ? t('access.inbounds.pathLabelInput') : t('access.inbounds.pathLabelDedicated')"
      placeholder="/ws"
      :supporting-text="t('access.inbounds.pathHint')"
    />

    <DkField
      v-if="allowUdsSocket"
      v-model="udsSocket"
      :label="t('access.inbounds.udsSocketLabel')"
      :placeholder="t('access.inbounds.udsSocketPlaceholder')"
      :supporting-text="isSharedHttps ? t('access.inbounds.udsSocketHint') : t('access.inbounds.dedicatedUdsHint')"
    />

    <!-- RAW -->
    <template v-if="isRaw">
      <DkSwitch
        v-model="draft.accept_proxy_protocol"
        justify="between"
        :label="t('access.inbounds.acceptProxyProtocolLabel')"
      />

      <DkSection
        :title="t('access.inbounds.rawHttpHeaderTitle')"
        surface="low"
        padding="sm"
      >
        <template #actions>
          <DkButton
            variant="text"
            size="sm"
            :icon="showRawHttpHeader ? 'chevron-up' : 'chevron-down'"
            @click="showRawHttpHeader = !showRawHttpHeader"
          >
            {{ showRawHttpHeader ? t('access.inbounds.collapseSection') : t('access.inbounds.expandSection') }}
          </DkButton>
        </template>

        <DkCollapse :open="showRawHttpHeader">
          <div class="nc-sub-pane">
            <DkSwitch
              v-model="draft.raw_http_enabled"
              justify="between"
              :label="t('access.inbounds.rawHttpEnabledLabel')"
            />
            <template v-if="draft.raw_http_enabled">
              <div class="nc-grid-2">
                <DkField v-model="draft.raw_http_version" :label="t('access.inbounds.rawHttpVersionLabel')" placeholder="1.1" />
                <DkField v-model="draft.raw_http_method" :label="t('access.inbounds.rawHttpMethodLabel')" placeholder="GET" />
                <DkField v-model="draft.raw_http_paths" :label="t('access.inbounds.rawHttpPathsLabel')" placeholder="/, /index.html" />
                <DkField v-model="draft.raw_http_response_version" :label="t('access.inbounds.rawHttpRespVersionLabel')" placeholder="1.1" />
                <DkField v-model="draft.raw_http_response_status" :label="t('access.inbounds.rawHttpRespStatusLabel')" placeholder="200" />
                <DkField v-model="draft.raw_http_response_reason" :label="t('access.inbounds.rawHttpRespReasonLabel')" placeholder="OK" />
              </div>
              <DkField
                v-model="draft.raw_http_headers"
                type="textarea"
                :rows="3"
                :label="t('access.inbounds.rawHttpReqHeadersLabel')"
                placeholder="Host: www.example.com"
              />
              <DkField
                v-model="draft.raw_http_response_headers"
                type="textarea"
                :rows="3"
                :label="t('access.inbounds.rawHttpRespHeadersLabel')"
                placeholder="Content-Type: application/octet-stream"
              />
            </template>
          </div>
        </DkCollapse>
      </DkSection>
    </template>

    <!-- XHTTP -->
    <template v-if="isXhttp">
      <div class="nc-grid-2">
        <DkField v-model="draft.host" :label="t('access.inbounds.transportHostLabel')" placeholder="example.com" />
        <DkField v-model="draft.x_padding_bytes" :label="t('access.inbounds.xhttpPaddingBytesLabel')" placeholder="100-1000" />
        <DkField v-model="draft.sc_max_each_post_bytes" :label="t('access.inbounds.xhttpScMaxPostLabel')" placeholder="1000000" />
        <DkField v-model="draft.sc_min_posts_interval_ms" :label="t('access.inbounds.xhttpScMinIntervalLabel')" placeholder="30" />
        <DkField v-model="draft.sc_max_buffered_posts" type="number" :label="t('access.inbounds.xhttpScMaxBufferedLabel')" placeholder="30" />
        <DkField v-model="draft.sc_stream_up_server_secs" :label="t('access.inbounds.xhttpScStreamUpSecsLabel')" placeholder="20-80" />
        <DkField v-model="draft.server_max_header_bytes" type="number" :label="t('access.inbounds.xhttpMaxHeaderBytesLabel')" placeholder="0" />
      </div>

      <div class="nc-grid-2">
        <DkSwitch v-model="draft.no_grpc_header" justify="between" :label="t('access.inbounds.xhttpNoGrpcHeaderLabel')" />
        <DkSwitch v-model="draft.no_sse_header" justify="between" :label="t('access.inbounds.xhttpNoSseHeaderLabel')" />
      </div>

      <DkField
        v-model="draft.headers"
        type="textarea"
        :rows="2"
        :label="t('access.inbounds.customHeadersLabel')"
        :placeholder="t('access.inbounds.customHeadersPlaceholder')"
      />

      <DkSection :title="t('access.inbounds.xmuxTitle')" surface="low" padding="sm">
        <template #actions>
          <DkButton
            variant="text"
            size="sm"
            :icon="showXmux ? 'chevron-up' : 'chevron-down'"
            @click="showXmux = !showXmux"
          >
            {{ showXmux ? t('access.inbounds.collapseSection') : t('access.inbounds.expandSection') }}
          </DkButton>
        </template>
        <DkCollapse :open="showXmux">
          <div class="nc-grid-2 nc-pt">
            <DkField v-model="draft.xmux_max_concurrency" :label="t('access.inbounds.xmuxMaxConcurrencyLabel')" placeholder="16-32" />
            <DkField v-model="draft.xmux_max_connections" :label="t('access.inbounds.xmuxMaxConnectionsLabel')" placeholder="0" />
            <DkField v-model="draft.xmux_c_max_reuse_times" :label="t('access.inbounds.xmuxCMaxReuseLabel')" placeholder="64-128" />
            <DkField v-model="draft.xmux_h_max_request_times" :label="t('access.inbounds.xmuxHMaxReqLabel')" placeholder="600-900" />
            <DkField v-model="draft.xmux_h_max_reusable_secs" :label="t('access.inbounds.xmuxHMaxSecsLabel')" placeholder="1800-3000" />
            <DkField v-model="draft.xmux_h_keep_alive_period" type="number" :label="t('access.inbounds.xmuxHKeepAliveLabel')" placeholder="0" />
          </div>
        </DkCollapse>
      </DkSection>
    </template>

    <!-- WebSocket -->
    <template v-if="isWs">
      <div class="nc-grid-2">
        <DkField v-model="draft.host" :label="t('access.inbounds.transportHostLabel')" placeholder="example.com" />
        <DkField v-model="draft.ws_heartbeat_period" type="number" :label="t('access.inbounds.wsHeartbeatLabel')" placeholder="30" />
      </div>
      <DkSwitch
        v-model="draft.accept_proxy_protocol"
        justify="between"
        :label="t('access.inbounds.acceptProxyProtocolLabel')"
      />
      <DkField
        v-model="draft.headers"
        type="textarea"
        :rows="2"
        :label="t('access.inbounds.customHeadersLabel')"
        :placeholder="t('access.inbounds.customHeadersPlaceholder')"
      />
    </template>

    <!-- gRPC -->
    <template v-if="isGrpc">
      <div class="nc-grid-2">
        <DkField v-model="draft.grpc_service_name" :label="t('access.inbounds.grpcServiceNameLabel')" placeholder="GunService" />
        <DkField v-model="draft.grpc_authority" :label="t('access.inbounds.grpcAuthorityLabel')" placeholder="example.com" />
        <DkField v-model="draft.grpc_idle_timeout" type="number" :label="t('access.inbounds.grpcIdleTimeoutLabel')" placeholder="60" />
        <DkField v-model="draft.grpc_health_check_timeout" type="number" :label="t('access.inbounds.grpcHealthCheckTimeoutLabel')" placeholder="20" />
        <DkField v-model="draft.grpc_initial_windows_size" type="number" :label="t('access.inbounds.grpcInitialWindowLabel')" placeholder="0" />
      </div>
      <div class="nc-grid-2">
        <DkSwitch v-model="draft.grpc_multi_mode" justify="between" :label="t('access.inbounds.grpcMultiModeLabel')" />
        <DkSwitch v-model="draft.grpc_permit_without_stream" justify="between" :label="t('access.inbounds.grpcPermitWithoutStreamLabel')" />
      </div>
    </template>

    <!-- HTTPUpgrade -->
    <template v-if="isHttpupgrade">
      <DkField v-model="draft.host" :label="t('access.inbounds.transportHostLabel')" placeholder="example.com" />
      <DkSwitch
        v-model="draft.accept_proxy_protocol"
        justify="between"
        :label="t('access.inbounds.acceptProxyProtocolLabel')"
      />
      <DkField
        v-model="draft.headers"
        type="textarea"
        :rows="2"
        :label="t('access.inbounds.customHeadersLabel')"
        :placeholder="t('access.inbounds.customHeadersPlaceholder')"
      />
    </template>

    <!-- mKCP -->
    <template v-if="isMkcp">
      <DkBanner tone="info" :title="t('access.inbounds.mkcpFinalmaskHint')" />
      <div class="nc-grid-2">
        <DkField v-model="draft.kcp_mtu" type="number" :label="t('access.inbounds.kcpMtuLabel')" placeholder="1350" />
        <DkField v-model="draft.kcp_tti" type="number" :label="t('access.inbounds.kcpTtiLabel')" placeholder="50" />
        <DkField v-model="draft.kcp_uplink_capacity" type="number" :label="t('access.inbounds.kcpUplinkLabel')" placeholder="5" />
        <DkField v-model="draft.kcp_downlink_capacity" type="number" :label="t('access.inbounds.kcpDownlinkLabel')" placeholder="20" />
        <DkField v-model="draft.kcp_cwnd_multiplier" type="number" :label="t('access.inbounds.kcpCwndLabel')" placeholder="1" />
        <DkField v-model="draft.kcp_max_sending_window" type="number" :label="t('access.inbounds.kcpMaxWindowLabel')" placeholder="2097152" />
        <DkSelect
          :model-value="draft.kcp_header_type"
          :label="t('access.inbounds.kcpHeaderTypeLabel')"
          :options="mkcpHeaderTypeOptions"
          @update:model-value="v => { draft.kcp_header_type = v as '' | MkcpHeaderType }"
        />
        <DkField v-model="draft.kcp_seed" :label="t('access.inbounds.kcpSeedLabel')" :placeholder="t('access.common.optional')" />
      </div>
    </template>

    <!-- Shared Collapsible Sockopt -->
    <InboundSockoptSection v-if="supportsSockopt" v-model="draft.sockopt" />
  </div>
</template>

<style scoped>
.nc-tab-pane {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.nc-sub-pane {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-top: 6px;
}
.nc-grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 10px;
}
.nc-pt {
  padding-top: 6px;
}
</style>
