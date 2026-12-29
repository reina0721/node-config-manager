<script setup lang="ts">
import type { NavContribution } from '~/sdk'
import { useConsoleI18n } from '~/platform/i18n'
import { DkNavItem } from '~/ui'
import { useRouter } from 'vue-router'

const props = defineProps<{
  item: NavContribution
  current?: boolean
  compact?: boolean
}>()

const router = useRouter()
const { t } = useConsoleI18n()
</script>

<template>
  <DkNavItem
    tone="sidebar"
    :href="props.item.to"
    :label="t(props.item.labelKey)"
    :icon="props.item.icon"
    :active="props.current"
    :compact="props.compact"
    @navigate="() => router.push(props.item.to)"
  />
</template>
