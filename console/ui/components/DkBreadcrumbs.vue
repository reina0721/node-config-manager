<script setup lang="ts">
import { vRipple } from '../motion-ripple/directive.ts'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import DkIcon from './DkIcon.vue'

export interface DkBreadcrumbItem {
  readonly label: string
  readonly to?: string
  readonly icon?: string
}

defineProps<{
  items: readonly DkBreadcrumbItem[]
  label?: string
}>()

const labels = useControlLabels()

const emit = defineEmits<{
  navigate: [to: string]
}>()

function onLinkClick(ev: MouseEvent, to: string) {
  if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return
  ev.preventDefault()
  emit('navigate', to)
}
</script>

<template>
  <nav v-if="items.length > 0" class="dk-breadcrumbs" :aria-label="label ?? labels.breadcrumb">
    <ol class="dk-breadcrumbs__list">
      <li
        v-for="(item, idx) in items"
        :key="`${item.label}-${idx}`"
        class="dk-breadcrumbs__item"
      >
        <DkIcon
          v-if="idx > 0"
          name="chevron-right"
          :size="13"
          class="dk-breadcrumbs__sep"
        />

        <a
          v-if="item.to && idx < items.length - 1"
          v-ripple
          :href="item.to"
          class="dk-breadcrumbs__link dk-press-actuator"
          @click="onLinkClick($event, item.to)"
        >
          <DkIcon v-if="item.icon" :name="item.icon" :size="14" />
          <span class="dk-breadcrumbs__text">{{ item.label }}</span>
        </a>

        <span
          v-else
          class="dk-breadcrumbs__current"
          :class="{ 'dk-breadcrumbs__current--muted': items.length === 1 || idx < items.length - 1 }"
          :aria-current="items.length > 1 && idx === items.length - 1 ? 'location' : undefined"
        >
          <DkIcon v-if="item.icon" :name="item.icon" :size="14" />
          <span class="dk-breadcrumbs__text">{{ item.label }}</span>
        </span>
      </li>
    </ol>
  </nav>
</template>

<style scoped>
.dk-breadcrumbs {
  min-inline-size: 0;
  overflow: hidden;
}

.dk-breadcrumbs__list {
  display: flex;
  align-items: center;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
  min-inline-size: 0;
}

.dk-breadcrumbs__item {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  min-inline-size: 0;
}

.dk-breadcrumbs__sep {
  flex-shrink: 0;
  color: var(--md-sys-color-outline);
}

.dk-breadcrumbs__link,
.dk-breadcrumbs__current {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  min-inline-size: 0;
  font-size: var(--dk-text-body);
  line-height: var(--dk-leading-tight);
}

.dk-breadcrumbs__link {
  position: relative;
  padding: 4px 7px;
  border-radius: var(--dk-radius-sm);
  color: var(--md-sys-color-on-surface-variant);
  font-weight: var(--dk-weight-medium);
  text-decoration: none;
}

@media (hover: hover) {
  .dk-breadcrumbs__link:hover {
    background: var(--dk-surface-subtle);
    color: var(--md-sys-color-on-surface);
  }
}

.dk-breadcrumbs__current {
  padding: 2px 4px;
  color: var(--md-sys-color-on-surface);
  font-weight: var(--dk-weight-semibold);
}

.dk-breadcrumbs__current--muted {
  color: var(--md-sys-color-on-surface-variant);
  font-weight: var(--dk-weight-medium);
}

.dk-breadcrumbs__text {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
