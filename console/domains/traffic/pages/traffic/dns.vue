<script setup lang="ts">
import { useQuery, useQueryClient } from '@tanstack/vue-query'
import { reportApiErrorToast } from '~/platform/data'
import { useConsoleI18n } from '~/platform/i18n'
import {
  DkAsyncBoundary,
  DkBadge,
  DkBanner,
  DkButton,
  DkField,
  DkKeyValue,
  DkSettingGroup,
  DkSettingRow,
  DkTonalRow,
  DkWorkPage,
  useToast,
} from '~/ui'
import { computed, ref } from 'vue'
import { fetchDns, updateDns } from '../../api/trafficApi.ts'

const { t } = useConsoleI18n()
const toast = useToast()
const queryClient = useQueryClient()

const query = useQuery({
  queryKey: ['nodectl', 'dns'],
  queryFn: fetchDns,
})

const payload = computed(() => (query.data.value?.data ?? {}) as {
  domain?: string
  reality_domain?: string
  cloudflare_token_configured?: boolean
  acme_email_configured?: boolean
  tls_cert_present?: boolean
})

const cloudflareToken = ref('')
const acmeEmail = ref('')
const busy = ref(false)
const lastMessage = ref<string | null>(null)

async function save(provision: boolean) {
  busy.value = true
  lastMessage.value = null
  try {
    const res = await updateDns({
      cloudflare_token: cloudflareToken.value.trim() || null,
      acme_email: acmeEmail.value.trim() || null,
      provision,
    })
    const data = res.data as { provisioned?: string | null }
    cloudflareToken.value = ''
    if (provision && data.provisioned) {
      lastMessage.value = data.provisioned
      toast.success('DNS 同步与 TLS 证书签发完成')
    } else {
      toast.success('凭据已安全保存至宿主机 0600 目录')
    }
    await queryClient.invalidateQueries({ queryKey: ['nodectl', 'dns'] })
  } catch (err) {
    reportApiErrorToast(err)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <DkWorkPage :title="t('traffic.dns.title')" :description="t('traffic.dns.description')">
    <template #actions>
      <DkButton variant="tonal" icon="refresh-cw" :loading="query.isFetching.value" @click="query.refetch()">
        刷新
      </DkButton>
    </template>

    <DkAsyncBoundary :loading="query.isPending.value" :error="query.error.value" @retry="query.refetch()">
      <DkBanner v-if="lastMessage" tone="success" title="同步成功" :description="lastMessage" />

      <DkSettingGroup icon="globe" title="域名与证书状态" description="实时检查当前域名解析凭据与宿主机正式 TLS 证书状态">
        <DkKeyValue
          :items="[
            { key: 'domain', label: '主域名', value: payload.domain || '—' },
            { key: 'reality', label: 'REALITY 域名', value: payload.reality_domain || '—' },
          ]"
        />
        <div class="nc-status-rows">
          <DkTonalRow label="Cloudflare API Token" description="仅保存至宿主机 0600 私有凭据文件，绝不回显">
            <DkBadge :tone="payload.cloudflare_token_configured ? 'success' : 'warning'" size="sm">
              {{ payload.cloudflare_token_configured ? '已配置' : '未配置' }}
            </DkBadge>
          </DkTonalRow>
          <DkTonalRow label="ACME 证书联系邮箱" description="用于 Let's Encrypt 证书注册与续期通知">
            <DkBadge :tone="payload.acme_email_configured ? 'success' : 'neutral'" size="sm">
              {{ payload.acme_email_configured ? '已配置' : '未配置' }}
            </DkBadge>
          </DkTonalRow>
          <DkTonalRow label="正式 TLS 证书（fullchain.pem）" description="签发完成后可直接在 443 端口启用正式域名 HTTPS">
            <DkBadge :tone="payload.tls_cert_present ? 'success' : 'warning'" size="sm">
              {{ payload.tls_cert_present ? '已就绪' : '待签发' }}
            </DkBadge>
          </DkTonalRow>
        </div>
      </DkSettingGroup>

      <DkSettingGroup icon="key" title="配置凭据并一键签发证书" description="留空则沿用宿主机已保存的凭据">
        <DkSettingRow title="Cloudflare API Token" description="需要 Zone:DNS:Edit 权限（填写后将自动同步主域名与 REALITY 域名的 A/AAAA 记录）">
          <DkField v-model="cloudflareToken" type="password" placeholder="粘贴新 Token 或留空保持不变" autocomplete="off" />
        </DkSettingRow>
        <DkSettingRow title="ACME 邮箱（可选）" description="Let's Encrypt 注册邮箱">
          <DkField v-model="acmeEmail" placeholder="operator@example.com" autocomplete="off" />
        </DkSettingRow>
        <div class="nc-actions">
          <DkButton variant="tonal" :loading="busy" @click="save(false)">
            仅保存凭据
          </DkButton>
          <DkButton variant="filled" icon="shield-check" :loading="busy" @click="save(true)">
            一键同步 DNS 并签发 TLS 证书
          </DkButton>
        </div>
      </DkSettingGroup>
    </DkAsyncBoundary>
  </DkWorkPage>
</template>

<style scoped>
.nc-status-rows {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 12px;
}
.nc-actions {
  display: flex;
  justify-content: flex-end;
  gap: 10px;
  margin-top: 12px;
}
</style>
