<script setup lang="ts">
import { computed, ref } from 'vue'
import { vRipple } from '../motion-ripple/directive.ts'
import { useSlidingIndicator } from '../motion/useSlidingIndicator.ts'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import { TabsList, TabsRoot, TabsTrigger } from '../overlays-adapter/index.ts'
import DkCompactSelect from './DkCompactSelect.vue'
import DkIcon from './DkIcon.vue'

export interface DkTabItem {
  id: string
  label: string
  icon?: string
  badge?: string | number
}

const props = defineProps<{
  label?: string
  modelValue: string
  items: readonly DkTabItem[]
}>()

const emit = defineEmits<{ 'update:modelValue': [id: string] }>()
const activeIndex = computed(() => props.items.findIndex(item => item.id === props.modelValue))

const shell = ref<HTMLElement>()
const strip = ref<{ $el?: HTMLElement } | HTMLElement>()
const track = ref<HTMLElement>()
const indicator = ref<HTMLElement>()
const folded = ref(false)
const labels = useControlLabels()
const options = computed(() => props.items.map(item => ({ value: item.id, label: item.label })))
const current = computed(() => props.items[activeIndex.value] ?? props.items[0])

useSlidingIndicator({
  shellRef: shell,
  trackRef: track,
  listRef: strip,
  indicatorRef: indicator,
  itemSelector: '[role="tab"]',
  activeIndex: () => activeIndex.value,
  activeKey: () => props.modelValue,
  watchDeps: () => props.items,
  folded,
})

function onValueChange(next: string | number) {
  const id = String(next)
  if (id !== props.modelValue) {
    emit('update:modelValue', id)
  }
}
</script>

<template>
  <div ref="shell" class="dk-tabs-shell">
    <div class="dk-tabs-viewport" :class="{ 'dk-tabs-viewport--folded': folded }" :inert="folded">
      <div ref="track" class="dk-tabs-track">
        <span ref="indicator" class="dk-tabs__indicator" aria-hidden="true" />
        <TabsRoot :model-value="modelValue" activation-mode="manual" @update:model-value="onValueChange">
          <TabsList ref="strip" class="dk-tabs" :aria-label="label || labels.sections">
            <TabsTrigger
              v-for="item in items"
              :key="item.id"
              v-ripple
              :value="item.id"
              :data-id="item.id"
              class="dk-tabs__trigger"
              @click="!$event.defaultPrevented && onValueChange(item.id)"
            >
              <DkIcon v-if="item.icon" :name="item.icon" :size="15" class="dk-tabs__icon" />
              <span class="dk-tabs__label" :data-label="item.label"><span>{{ item.label }}</span></span>
              <span v-if="item.badge !== undefined" class="dk-tabs__badge dk-tabular">{{ item.badge }}</span>
            </TabsTrigger>
          </TabsList>
        </TabsRoot>
      </div>
    </div>
    <DkCompactSelect
      v-if="folded && current"
      show-label
      :model-value="modelValue"
      :selected-label="current.label"
      :label="label || labels.sections"
      :options="options"
      :icon="current.icon || 'list-checks'"
      @update:model-value="emit('update:modelValue', $event)"
    />
  </div>
</template>

<style scoped>
.dk-tabs-shell {
  min-inline-size: 0;
  inline-size: fit-content;
  max-inline-size: 100%;
}
.dk-tabs-viewport {
  overflow: clip;
}
.dk-tabs-viewport--folded {
  block-size: 0;
  visibility: hidden;
}
.dk-tabs-track {
  display: inline-grid;
  vertical-align: top;
  width: max-content;
  position: relative;
  isolation: isolate;
  border-radius: var(--dk-radius-pill);
  background: var(--dk-surface-inset);
}
.dk-tabs__indicator {
  position: absolute;
  top: 0;
  left: 0;
  z-index: 0;
  pointer-events: none;
  visibility: hidden;
  background: var(--dk-tab-indicator-bg);
  box-shadow: var(--dk-tab-indicator-shadow);
  border-radius: var(--dk-radius-pill);
}
.dk-tabs__indicator[data-moving] {
  transition:
    transform 180ms var(--dk-ease-out-smooth),
    width 180ms var(--dk-ease-out-smooth);
}
:root[data-reduced-motion='true'] .dk-tabs__indicator {
  transition: none;
}
@media (prefers-reduced-motion: reduce) {
  .dk-tabs__indicator[data-moving] {
    transition: none;
  }
}
.dk-tabs {
  position: relative;
  z-index: 1;
  display: inline-flex;
  align-items: center;
  width: max-content;
  min-width: 0;
  padding: 4px;
  border-radius: var(--dk-radius-pill);
  background: transparent;
}
.dk-tabs__trigger {
  position: relative;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: 1 0 auto;
  gap: 6px;
  min-block-size: 30px;
  padding-inline: clamp(10px, 1.2vw, 15px);
  border: 0;
  border-radius: var(--dk-radius-pill);
  background: transparent;
  color: var(--md-sys-color-on-surface-variant);
  font: inherit;
  font-size: var(--dk-text-body);
  font-weight: 540;
  line-height: 1.25;
  white-space: nowrap;
  cursor: pointer;
  user-select: none;
  transition: color var(--dk-duration-fast) var(--dk-ease-out-smooth);
}
@media (hover: hover) {
  .dk-tabs__trigger:hover {
    color: var(--dk-color-primary-strong, var(--md-sys-color-primary));
  }
}
.dk-tabs__trigger[aria-selected='true'] {
  --ripple: color-mix(in srgb, var(--md-sys-color-primary) 20%, transparent);
  color: var(--dk-color-primary-strong, var(--md-sys-color-primary));
  font-weight: 650;
}
.dk-tabs__trigger[aria-selected='true'] .dk-tabs__icon {
  color: var(--md-sys-color-primary);
}
.dk-tabs__trigger:focus-visible:not([data-dk-pointer-restored]) {
  outline: 2px solid var(--md-sys-color-primary);
  outline-offset: -2px;
}
.dk-tabs__label {
  display: inline-grid;
}
.dk-tabs__label > span,
.dk-tabs__label::before {
  grid-area: 1 / 1;
}
/* Reserve the selected label width so adjacent pointer targets stay still. */
.dk-tabs__label::before {
  content: attr(data-label);
  visibility: hidden;
  font-weight: 650;
}
@media (forced-colors: active) {
  .dk-tabs__trigger[aria-selected='true'] {
    outline: 2px solid Highlight;
    outline-offset: -3px;
  }
  .dk-tabs__indicator {
    border: 1px solid Highlight;
  }
}
.dk-tabs__badge {
  display: inline-grid;
  place-items: center;
  min-inline-size: calc(3.5ch + 12px);
  margin-inline-start: 2px;
  padding: 1px 6px;
  border-radius: var(--dk-radius-pill);
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-on-primary-container);
  font-size: var(--dk-text-2xs);
  font-weight: var(--dk-weight-semibold);
}
</style>
