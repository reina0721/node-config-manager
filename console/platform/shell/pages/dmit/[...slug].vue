<script setup lang="ts">
import { onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'

const route = useRoute()
const router = useRouter()

const LEGACY_MAP: Record<string, string> = {
  '': '/',
  overview: '/',
  inbounds: '/access/inbounds',
  'proxy-access': '/access/clients',
  share: '/access/share',
  clients: '/access/clients-export',
  nodes: '/access/inbounds',
  routing: '/traffic/routing',
  network: '/traffic/egress',
  dns: '/web/sites?tab=tls',
  services: '/operations/services',
  operations: '/operations/jobs',
  fleet: '/operations/fleet',
  versions: '/operations/versions',
  backups: '/operations/backups',
  config: '/config/node',
  presets: '/config/presets',
  panel: '/system/panel',
  xray: '/system/xray',
}

onMounted(() => {
  const raw = Array.isArray(route.params.slug) ? route.params.slug.join('/') : String(route.params.slug ?? '')
  const target = LEGACY_MAP[raw.replace(/^\/+|\/+$/g, '')] ?? '/'
  void router.replace(target)
})
</script>

<template>
  <div />
</template>
