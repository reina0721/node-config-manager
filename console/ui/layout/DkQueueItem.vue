<script setup lang="ts">
import DkCheckbox from '../components/DkCheckbox.vue'
import { vRipple } from '../motion-ripple/directive.ts'
import { isNestedAction } from '../motion-ripple/press.ts'

withDefaults(
  defineProps<{
    title?: string
    subtitle?: string
    active?: boolean
    selectable?: boolean
    selected?: boolean
    selectLabel?: string
    actionLabel?: string
    selectionRole?: 'button' | 'radio'
  }>(),
  {
    title: undefined,
    subtitle: undefined,
    active: false,
    selectable: false,
    selected: false,
    selectLabel: undefined,
    actionLabel: undefined,
    selectionRole: 'button',
  },
)

const emit = defineEmits<{
  select: []
  'update:selected': [checked: boolean]
}>()

function onRowClick(ev: MouseEvent) {
  if (isNestedAction(ev, ev.currentTarget as HTMLElement)) return
  emit('select')
}
</script>

<template>
  <div
    class="dk-queue-item"
    :class="{ 'dk-queue-item--active': active }"
    @click="onRowClick"
  >
    <div v-if="selectable" class="dk-queue-item__check" @click.stop>
      <DkCheckbox
        :aria-label="selectLabel ?? actionLabel ?? title"
        :model-value="selected"
        @update:model-value="val => emit('update:selected', val)"
      />
    </div>

    <button
      v-ripple
      type="button"
      class="dk-queue-item__trigger dk-press-row"
      :role="selectionRole === 'radio' ? 'radio' : undefined"
      :aria-checked="selectionRole === 'radio' ? active : undefined"
      :aria-pressed="selectionRole === 'button' ? active : undefined"
      :aria-label="actionLabel ?? title"
      @click.stop="emit('select')"
    >
      <span v-if="$slots.media" class="dk-queue-item__media">
        <slot name="media" />
      </span>

      <span class="dk-queue-item__body">
        <slot>
          <span v-if="$slots.badges" class="dk-queue-item__badges">
            <slot name="badges" />
          </span>
          <span v-if="title" class="dk-queue-item__title">{{ title }}</span>
          <span v-if="subtitle || $slots.meta" class="dk-queue-item__meta">
            <slot name="meta">{{ subtitle }}</slot>
          </span>
        </slot>
      </span>

      <span v-if="$slots.trailing" class="dk-queue-item__trailing">
        <slot name="trailing" />
      </span>
    </button>
  </div>
</template>

<style scoped>
.dk-queue-item {
  position: relative;
  display: flex;
  align-items: stretch;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
  transition:
    background-color var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth),
    box-shadow var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth);
}

@media (hover: hover) {
  .dk-queue-item:not(.dk-queue-item--active):hover {
    background: var(--dk-surface-inset);
  }
}

.dk-queue-item--active {
  --ripple: color-mix(in srgb, var(--md-sys-color-primary) 18%, transparent);
  background: color-mix(in srgb, var(--md-sys-color-primary-container) 62%, var(--dk-surface-card));
  box-shadow: inset 0 0 0 1.5px color-mix(in srgb, var(--md-sys-color-primary) 34%, transparent);
}

.dk-queue-item__check {
  display: flex;
  align-items: center;
  padding-inline-start: 11px;
  padding-inline-end: 2px;
}

.dk-queue-item__trigger {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex: 1 1 auto;
  min-inline-size: 0;
  padding: 10px 12px;
  border: none;
  border-radius: var(--dk-radius-md);
  background: transparent;
  color: inherit;
  font: inherit;
  text-align: start;
  cursor: pointer;
}

.dk-queue-item__media {
  flex-shrink: 0;
}

.dk-queue-item__body {
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1 1 auto;
  min-inline-size: 0;
}

.dk-queue-item__trailing {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 4px;
  flex-shrink: 0;
}

.dk-queue-item__badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 5px;
}

.dk-queue-item__title {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dk-queue-item__meta {
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-normal);
  color: var(--md-sys-color-on-surface-variant);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (forced-colors: active) {
  .dk-queue-item--active {
    outline: 2px solid Highlight;
    outline-offset: -2px;
  }
}
</style>
