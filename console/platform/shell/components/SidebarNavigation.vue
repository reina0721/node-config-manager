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
  proxy: 'cable',
  infra: 'server',
  access: 'key-round',
  traffic: 'network',
  operations: 'activity',
  config: 'sliders',
  system: 'shield-check',
}

const flyout = ref<NavGroup | null>(null)

watch(() => props.compact, () => {
  flyout.value = null
})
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
        <div
          class="dk-nav-group__heading"
          :class="{ 'dk-nav-group__heading--active': activeGroup === section.group }"
        >
          {{ section.label }}
        </div>
        <div class="dk-nav-group__links">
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
  gap: 8px;
  padding: 2px;
}
.dk-nav-group {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.dk-nav-group__heading {
  padding: 6px 10px 2px;
  font-size: var(--dk-text-2xs);
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--dk-sidebar-muted);
  user-select: none;
}
.dk-nav-group__heading--active {
  color: var(--dk-sidebar-on-surface);
}
.dk-nav-group__links {
  display: flex;
  flex-direction: column;
  gap: 2px;
}
</style>
