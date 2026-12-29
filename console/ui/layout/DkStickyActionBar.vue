<script setup lang="ts">
import DkIcon from '../components/DkIcon.vue'

withDefaults(
  defineProps<{
    visible?: boolean
    summary?: string
    tone?: 'primary' | 'warning'
  }>(),
  {
    visible: true,
    tone: 'primary',
  },
)
</script>

<template>
  <Transition name="dk-sticky-bar" type="transition">
    <div
      v-if="visible"
      class="dk-sticky-bar"
      :class="`dk-sticky-bar--${tone}`"
      role="region"
    >
      <div class="dk-sticky-bar__summary">
        <span class="dk-sticky-bar__dot" aria-hidden="true">
          <DkIcon name="sparkles" :size="13" />
        </span>
        <slot name="summary">
          <span v-if="summary" class="dk-sticky-bar__summary-text">{{ summary }}</span>
        </slot>
      </div>

      <div v-if="$slots.input" class="dk-sticky-bar__input">
        <slot name="input" />
      </div>

      <div class="dk-sticky-bar__actions">
        <slot name="actions" />
      </div>
    </div>
  </Transition>
</template>

<style scoped>
.dk-sticky-bar {
  position: sticky;
  bottom: 14px;
  z-index: var(--dk-z-sticky, 10);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px 16px;
  padding: 12px 16px;
  border-radius: var(--dk-radius-xl);
  background: color-mix(in srgb, var(--dk-surface-overlay) 92%, var(--md-sys-color-primary-container));
  backdrop-filter: blur(14px);
  box-shadow: var(--dk-shadow-overlay);
}

.dk-sticky-bar--warning {
  background: color-mix(in srgb, var(--dk-surface-overlay) 90%, var(--dk-color-warning-container));
}

.dk-sticky-bar__summary {
  display: flex;
  align-items: center;
  gap: 8px;
  min-inline-size: 0;
}

.dk-sticky-bar__dot {
  display: inline-grid;
  place-items: center;
  width: 24px;
  height: 24px;
  border-radius: 999px;
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-primary);
  flex-shrink: 0;
}

.dk-sticky-bar__summary-text {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface);
}

.dk-sticky-bar__input {
  flex: 1 1 240px;
  min-inline-size: 0;
}

.dk-sticky-bar__actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  margin-inline-start: auto;
}

.dk-sticky-bar-enter-active {
  transition:
    opacity var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth),
    transform var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth);
}

.dk-sticky-bar-leave-active {
  transition:
    opacity var(--dk-duration-exit, 90ms) var(--dk-ease-exit),
    transform var(--dk-duration-exit, 90ms) var(--dk-ease-exit);
}

.dk-sticky-bar-enter-from,
.dk-sticky-bar-leave-to {
  opacity: 0;
  transform: translate3d(0, 8px, 0);
}
</style>
