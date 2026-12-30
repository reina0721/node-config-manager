<script setup lang="ts">
import DkIcon from '../components/DkIcon.vue'
import DkTooltip from '../components/DkTooltip.vue'
import { vRipple } from '../motion-ripple/directive.ts'

const props = withDefaults(
  defineProps<{
    href?: string
    label?: string
    icon?: string
    trailingIcon?: string
    current?: boolean
    compact?: boolean
    external?: boolean
    tone?: 'sidebar' | 'brand' | 'list'
    tooltipSide?: 'top' | 'right' | 'bottom' | 'left'
    disabled?: boolean
  }>(),
  {
    href: undefined,
    label: undefined,
    icon: undefined,
    trailingIcon: undefined,
    current: false,
    compact: false,
    external: false,
    tone: 'sidebar',
    tooltipSide: 'right',
    disabled: false,
  },
)

const emit = defineEmits<{
  navigate: [href: string, event: MouseEvent]
  click: [event: MouseEvent]
}>()

function onClick(ev: MouseEvent) {
  if (props.disabled) {
    ev.preventDefault()
    return
  }
  emit('click', ev)
  if (props.href && !props.external) {
    if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) {
      return
    }
    ev.preventDefault()
    emit('navigate', props.href, ev)
  }
}
</script>

<template>
  <DkTooltip :label="label ?? ''" :disabled="!compact || !label" :side="tooltipSide">
    <component
      :is="href ? 'a' : 'button'"
      v-bind="$attrs"
      v-ripple="!disabled"
      :type="href ? undefined : 'button'"
      :href="href"
      :target="external ? '_blank' : undefined"
      :rel="external ? 'noopener noreferrer' : undefined"
      :disabled="href ? undefined : (disabled || undefined)"
      :aria-disabled="href && disabled ? 'true' : undefined"
      :aria-current="current ? 'page' : undefined"
      :aria-label="label"
      class="dk-nav-item dk-press-nav"
      :class="[
        `dk-nav-item--${tone}`,
        {
          'dk-nav-item--compact': compact,
          'dk-nav-item--disabled': disabled,
        },
      ]"
      @click="onClick"
    >
      <slot>
        <DkIcon v-if="icon" :name="icon" :size="tone === 'list' ? 17 : 16" class="dk-nav-item__icon" />
        <span v-if="!compact && label" class="dk-nav-item__label">{{ label }}</span>
        <DkIcon
          v-if="!compact && trailingIcon"
          :name="trailingIcon"
          :size="tone === 'list' ? 14 : 12"
          class="dk-nav-item__trailing"
        />
      </slot>
    </component>
  </DkTooltip>
</template>

<script lang="ts">
export default {
  inheritAttrs: false,
}
</script>

<style scoped>
.dk-nav-item {
  position: relative;
  display: flex;
  align-items: center;
  gap: 9px;
  min-inline-size: 0;
  min-block-size: 36px;
  padding: 6px 10px;
  border: 0;
  border-radius: var(--dk-radius-pill);
  background: transparent;
  color: inherit;
  font: inherit;
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-medium);
  line-height: 1.3;
  text-align: start;
  text-decoration: none;
  cursor: pointer;
  user-select: none;
}

.dk-nav-item--compact {
  justify-content: center;
  padding-inline: 0;
  min-block-size: 38px;
}

/* 1. Sidebar Navigation Surface (global left rail + collapsed flyout + external footer link) */
.dk-nav-item--sidebar {
  color: var(--dk-sidebar-muted);
}

.dk-nav-item--sidebar > :deep(.dk-icon:first-of-type) {
  transform-box: fill-box;
  transform-origin: center;
  transition:
    scale var(--dk-duration-micro) var(--dk-ease-out-smooth),
    color var(--dk-duration-fast) var(--dk-ease-out-smooth);
}

@media (hover: hover) {
  .dk-nav-item--sidebar:not(.dk-nav-item--disabled):hover {
    background: var(--dk-sidebar-hover);
    color: var(--dk-sidebar-on-surface);
  }
  .dk-nav-item--sidebar:not(.dk-nav-item--disabled):hover > :deep(.dk-icon:first-of-type) {
    scale: var(--dk-nav-icon-hover-scale);
  }
}

.dk-nav-item--sidebar[data-dk-pressed] {
  scale: none;
}

.dk-nav-item--sidebar:not(.dk-nav-item--disabled)[data-dk-pressed] > :deep(.dk-icon:first-of-type) {
  scale: var(--dk-nav-icon-pressed-scale);
}

.dk-nav-item--sidebar[aria-current='page'],
.dk-nav-item--sidebar[aria-current='page']:hover {
  background: var(--dk-sidebar-selected);
  color: var(--dk-sidebar-on-selected);
  font-weight: var(--dk-weight-bold, 700);
  box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--dk-sidebar-selected-icon) 18%, transparent);
}

.dk-nav-item--sidebar[aria-current='page']::before {
  content: '';
  position: absolute;
  inset-inline-start: 0;
  inset-block: 7px;
  inline-size: 3px;
  border-radius: var(--dk-radius-pill);
  background: var(--dk-sidebar-selected-icon);
  pointer-events: none;
}

.dk-nav-item--sidebar[aria-current='page'] > :deep(.dk-icon:first-of-type) {
  color: var(--dk-sidebar-selected-icon);
}

/* 2. Brand Identity Header Link */
.dk-nav-item--brand {
  gap: 11px;
  padding: 6px 8px;
  border-radius: var(--dk-radius-md);
}

@media (hover: hover) {
  .dk-nav-item--brand:not(.dk-nav-item--disabled):hover {
    background: var(--dk-sidebar-hover);
  }
}

/* 3. Workspace Quick-Action Tile Link (3-part leading icon + fluid label + right-pinned trailing icon) */
.dk-nav-item--list {
  gap: 8px;
  min-block-size: 42px;
  padding: 8px 10px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
  color: var(--md-sys-color-on-surface);
}

.dk-nav-item--list .dk-nav-item__icon {
  color: var(--md-sys-color-primary);
}

@media (hover: hover) {
  .dk-nav-item--list:not(.dk-nav-item--disabled):hover {
    background: var(--md-sys-color-primary-container);
    color: var(--md-sys-color-on-primary-container);
  }
  .dk-nav-item--list:not(.dk-nav-item--disabled):hover .dk-nav-item__trailing {
    color: var(--md-sys-color-primary);
  }
}

.dk-nav-item--disabled {
  opacity: 0.48;
  cursor: default;
}

.dk-nav-item__icon,
.dk-nav-item__trailing {
  flex: none;
}

.dk-nav-item__label {
  min-inline-size: 0;
  flex: 1 1 auto;
  overflow-wrap: anywhere;
}

.dk-nav-item--sidebar .dk-nav-item__trailing {
  color: currentColor;
  opacity: 0.52;
}

.dk-nav-item--list .dk-nav-item__trailing {
  color: var(--md-sys-color-on-surface-variant);
}

@media (forced-colors: active) {
  .dk-nav-item[aria-current='page'] {
    outline: 2px solid Highlight;
    outline-offset: -2px;
  }
}
</style>
