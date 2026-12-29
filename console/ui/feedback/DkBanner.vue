<script setup lang="ts">
import { computed } from 'vue'
import DkIcon from '../components/DkIcon.vue'

const props = withDefaults(
  defineProps<{
    tone?: 'info' | 'success' | 'warning' | 'danger' | 'security' | 'maintenance' | 'neutral'
    title?: string
    description?: string
    icon?: string
  }>(),
  {
    tone: 'info',
    title: undefined,
    description: undefined,
    icon: undefined,
  },
)

const resolvedIcon = computed(() => {
  if (props.icon) return props.icon
  switch (props.tone) {
    case 'success':
      return 'check-circle'
    case 'warning':
      return 'alert-triangle'
    case 'danger':
      return 'shield-alert'
    case 'security':
      return 'lock'
    case 'maintenance':
      return 'sliders'
    default:
      return 'info'
  }
})
</script>

<template>
  <div
    class="dk-banner"
    :class="`dk-banner--${tone}`"
    :role="tone === 'danger' ? 'alert' : tone === 'warning' ? 'status' : undefined"
  >
    <DkIcon :name="resolvedIcon" :size="17" class="dk-banner__icon" />
    <div class="dk-banner__body">
      <strong v-if="title" class="dk-banner__title">{{ title }}</strong>
      <div v-if="$slots.default || description" class="dk-banner__desc">
        <slot>{{ description }}</slot>
      </div>
    </div>
    <div v-if="$slots.actions" class="dk-banner__actions">
      <slot name="actions" />
    </div>
  </div>
</template>

<style scoped>
.dk-banner {
  display: flex;
  align-items: flex-start;
  gap: var(--dk-space-3, 12px);
  padding: 11px 14px;
  border-radius: var(--dk-radius-md);
  min-inline-size: 0;
}

.dk-banner--info {
  background: var(--dk-color-info-container);
  color: var(--md-sys-color-on-surface);
}
.dk-banner--info .dk-banner__icon {
  color: var(--dk-color-info);
}

.dk-banner--success {
  background: var(--dk-color-success-container);
  color: var(--md-sys-color-on-surface);
}
.dk-banner--success .dk-banner__icon {
  color: var(--dk-color-success);
}

.dk-banner--warning {
  background: var(--dk-color-warning-container);
  color: var(--md-sys-color-on-surface);
}
.dk-banner--warning .dk-banner__icon {
  color: var(--dk-color-warning);
}

.dk-banner--danger {
  background: var(--md-sys-color-error-container);
  color: var(--md-sys-color-on-error-container);
}
.dk-banner--danger .dk-banner__icon {
  color: var(--md-sys-color-error);
}

.dk-banner--security {
  background: var(--dk-security-container);
  color: var(--dk-on-security-container);
}

.dk-banner--maintenance {
  background: var(--dk-maintenance-container);
  color: var(--dk-on-maintenance-container);
}

.dk-banner--neutral {
  background: var(--dk-surface-subtle);
  color: var(--md-sys-color-on-surface);
}
.dk-banner--neutral .dk-banner__icon {
  color: var(--md-sys-color-on-surface-variant);
}

.dk-banner__icon {
  flex-shrink: 0;
  margin-block-start: 2px;
}

.dk-banner__body {
  display: flex;
  flex-direction: column;
  gap: 2px;
  flex: 1 1 auto;
  min-inline-size: 0;
}

.dk-banner__title {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
}

.dk-banner__desc {
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-normal);
  overflow-wrap: anywhere;
}

.dk-banner__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--dk-space-2, 8px);
  flex-shrink: 0;
}

@media (forced-colors: active) {
  .dk-banner {
    border: 1px solid CanvasText;
  }
}
</style>
