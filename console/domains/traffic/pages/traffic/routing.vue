<script setup lang="ts">
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkBadge,
  DkButton,
  DkField,
  DkGrid,
  DkKeyValue,
  DkSegmentedControl,
  DkSettingGroup,
  DkWorkPage,
} from '~/ui'
import { ref } from 'vue'
import { matchRoute, type RoutingMatchResponse } from '../../api/trafficApi.ts'

const { t } = useConsoleI18n()
const inbound = ref('vless-xhttp')
const domain = ref('example.com')
const ip = ref('')
const port = ref('443')
const network = ref<'tcp' | 'udp'>('tcp')
const busy = ref(false)
const result = ref<RoutingMatchResponse | null>(null)

const networkOptions = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
]

async function simulate() {
  busy.value = true
  try {
    result.value = await matchRoute({
      inbound: inbound.value.trim(),
      domain: domain.value.trim(),
      ip: ip.value.trim(),
      port: Number.parseInt(port.value, 10) || 443,
      network: network.value,
    })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('traffic.routing.title')" :description="t('traffic.routing.description')">
    <DkSettingGroup
      icon="git-branch"
      :title="t('traffic.routing.inputTitle')"
      :description="t('traffic.routing.inputDesc')"
    >
      <DkGrid :columns="2" gap="md">
        <DkField v-model="inbound" :label="t('traffic.routing.inbound')" />
        <DkField v-model="domain" :label="t('traffic.routing.domain')" />
        <DkField v-model="ip" :label="t('traffic.routing.ip')" />
        <DkField v-model="port" type="number" :label="t('traffic.routing.port')" />
      </DkGrid>
      <div class="nc-route-actions">
        <DkSegmentedControl
          :model-value="network"
          :options="networkOptions"
          @update:model-value="v => { network = v as 'tcp' | 'udp' }"
        />
        <DkButton variant="filled" icon="play" :loading="busy" @click="simulate">
          {{ t('traffic.routing.simulate') }}
        </DkButton>
      </div>
    </DkSettingGroup>

    <DkSettingGroup
      v-if="result"
      icon="check-circle"
      :title="t('traffic.routing.resultTitle')"
    >
      <template #badge>
        <DkBadge :tone="result.outbound === 'block' ? 'danger' : 'success'" size="sm">
          {{ result.outbound }}
        </DkBadge>
      </template>
      <DkKeyValue
        :columns="2"
        :items="[
          { key: 'outbound', label: t('traffic.routing.outbound'), value: result.outbound, mono: true },
          { key: 'rule', label: t('traffic.routing.rule'), value: result.rule_name || t('traffic.routing.defaultRule') },
          ...(result.matched_rule ? [{ key: 'rule_id', label: t('traffic.routing.ruleId'), value: result.matched_rule, mono: true }] : []),
        ]"
      />
    </DkSettingGroup>
  </DkWorkPage>
</template>

<style scoped>
.nc-route-actions {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-top: 6px;
}
</style>
