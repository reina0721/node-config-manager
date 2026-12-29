<script setup lang="ts">
import type { NavContribution, NavGroup } from '~/sdk'
import { DkNavFlyout, DkNavGroupButton } from '~/ui'
import { ref, watch } from 'vue'
import SidebarNavLink from './SidebarNavLink.vue'

const props = defineProps<{
  label: string
  groups: { group: NavGroup; label: string; items: NavContribution[] }[]
  activeGroup?: NavGroup
  activeId?: string
  compact: boolean
}>()

const icons: Record<NavGroup, string> = {
  workspace: 'layout-dashboard',
  access: 'key-round',
  traffic: 'network',
  operations: 'activity',
  config: 'sliders',
  system: 'shield-check',
}

const expanded = ref<NavGroup | null>(null)
const flyout = ref<NavGroup | null>(null)

watch([() => props.activeGroup, () => props.compact], () => {
  expanded.value = props.activeGroup ?? null
  flyout.value = null
}, { immediate: true })
</script>

<template>
  <nav class="dk-sidebar__nav" :aria-label="label">
    <div v-for="section in groups" :key="section.group" class="dk-nav-group">
      <SidebarNavLink
        v-if="section.items.length === 1 && section.items[0]"
        :item="section.items[0]"
        :current="activeId === section.items[0].id"
        :compact="compact"
      />
      <DkNavFlyout
        v-else-if="compact"
        :open="flyout === section.group"
        :label="section.label"
        @update:open="open => { flyout = open ? section.group : null }"
      >
        <template #trigger>
          <DkNavGroupButton
            compact
            :icon="icons[section.group]"
            :label="section.label"
            :current="activeGroup === section.group"
          />
        </template>
        <SidebarNavLink
          v-for="item in section.items"
          :key="item.id"
          :item="item"
          :current="activeId === item.id"
        />
      </DkNavFlyout>
      <template v-else>
        <DkNavGroupButton
          :icon="icons[section.group]"
          :label="section.label"
          :current="activeGroup === section.group"
          :aria-expanded="expanded === section.group"
          @click="expanded = expanded === section.group ? null : section.group"
        />
        <div v-show="expanded === section.group" class="dk-nav-group__links">
          <SidebarNavLink
            v-for="item in section.items"
            :key="item.id"
            :item="item"
            :current="activeId === item.id"
          />
        </div>
      </template>
    </div>
  </nav>
</template>

<style scoped>
.dk-sidebar__nav {
  min-height: 0;
  overflow-y: auto;
  flex: 1 1 auto;
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 2px;
}
.dk-nav-group__links {
  display: grid;
  gap: 2px;
  margin: 2px 0 6px 16px;
  padding-inline-start: 6px;
  border-inline-start: 1px solid color-mix(in srgb, var(--dk-sidebar-muted) 18%, transparent);
}
</style>
