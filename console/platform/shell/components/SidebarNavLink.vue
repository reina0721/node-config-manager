<script setup lang="ts">
import type { NavContribution } from '~/sdk'
import { useConsoleI18n } from '~/platform/i18n'
import { DkNavItem } from '~/ui'
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { useRuntimeConfig } from '#imports'

const props = defineProps<{
  item: NavContribution
  current?: boolean
  compact?: boolean
}>()

const router = useRouter()
const runtimeConfig = useRuntimeConfig()
const { t } = useConsoleI18n()

const resolvedHref = computed(() => {
  const base = String(runtimeConfig.app.baseURL || '/').replace(/\/+$/, '')
  const target = props.item.to.startsWith('/') ? props.item.to : `/${props.item.to}`
  return base ? `${base}${target}` : target
})
</script>

<template>
  <DkNavItem
    tone="sidebar"
    :href="resolvedHref"
    :label="t(props.item.labelKey)"
    :icon="props.item.icon"
    :current="props.current"
    :compact="props.compact"
    @navigate="() => router.push(props.item.to)"
  />
</template>
