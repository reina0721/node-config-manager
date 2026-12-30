<script setup lang="ts">
import DkIconButton from '../components/DkIconButton.vue'

withDefaults(
  defineProps<{
    title: string
    code?: string
    description?: string
    meta?: string
    layout?: 'horizontal' | 'stacked'
    controlWidth?: 'auto' | 'xs' | 'sm' | 'md' | 'lg' | 'full'
    dirty?: boolean
    resetLabel?: string
    disabled?: boolean
  }>(),
  {
    layout: 'horizontal',
    controlWidth: 'auto',
    dirty: false,
    disabled: false,
  },
)

const emit = defineEmits<{ reset: [] }>()
</script>

<template>
  <div
    class="dk-setting-row"
    :class="[
      `dk-setting-row--${layout}`,
      {
        'dk-setting-row--dirty': dirty,
        'dk-setting-row--disabled': disabled,
      },
    ]"
  >
    <div class="dk-setting-row__info">
      <div class="dk-setting-row__title-line">
        <span v-if="dirty" class="dk-setting-row__dirty-dot" aria-hidden="true" />
        <span class="dk-setting-row__title">{{ title }}</span>
        <code v-if="code && code !== title" class="dk-setting-row__code">{{ code }}</code>
        <slot name="badges" />
      </div>
      <p v-if="description" class="dk-setting-row__desc">{{ description }}</p>
      <div v-if="meta || $slots.meta" class="dk-setting-row__meta">
        <slot name="meta">{{ meta }}</slot>
      </div>
    </div>

    <div class="dk-setting-row__control-wrap">
      <div class="dk-setting-row__control" :class="`dk-setting-row__control--${controlWidth}`">
        <slot />
      </div>
      <DkIconButton
        v-if="dirty && resetLabel && !disabled"
        icon="rotate-ccw"
        size="sm"
        :label="resetLabel"
        @click="emit('reset')"
      />
    </div>
  </div>
</template>

<style scoped>
.dk-setting-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px 24px;
  padding-block: 12px;
  min-inline-size: 0;
}

.dk-setting-row + .dk-setting-row {
  border-top: 1px solid color-mix(in srgb, var(--md-sys-color-outline-variant) 50%, transparent);
}

.dk-setting-row:first-child {
  padding-block-start: 4px;
}

.dk-setting-row:last-child {
  padding-block-end: 4px;
}

.dk-setting-row--stacked {
  flex-direction: column;
  align-items: stretch;
  gap: 12px;
}

.dk-setting-row--disabled {
  opacity: 0.68;
}

.dk-setting-row__info {
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1 1 240px;
  min-inline-size: 0;
}

.dk-setting-row--stacked .dk-setting-row__info {
  flex: none;
}

.dk-setting-row__title-line {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px 8px;
}

.dk-setting-row__dirty-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: var(--md-sys-color-primary);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--md-sys-color-primary) 18%, transparent);
  flex-shrink: 0;
}

.dk-setting-row__title {
  font-size: var(--dk-text-base);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface);
  line-height: var(--dk-leading-snug);
}

.dk-setting-row__code {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-2xs);
  padding: 2px 6px;
  border-radius: var(--dk-radius-xs);
  background: var(--dk-surface-inset);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-setting-row__desc {
  margin: 0;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
  line-height: var(--dk-leading-normal);
  max-inline-size: 68ch;
  text-wrap: pretty;
}

.dk-setting-row__meta {
  font-size: var(--dk-text-xs);
  color: color-mix(in srgb, var(--md-sys-color-on-surface-variant) 84%, transparent);
  font-variant-numeric: tabular-nums;
}

.dk-setting-row__control-wrap {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  flex-shrink: 0;
  min-inline-size: 0;
}

.dk-setting-row--stacked .dk-setting-row__control-wrap {
  justify-content: stretch;
  inline-size: 100%;
}

.dk-setting-row__control {
  min-inline-size: 0;
}

.dk-setting-row__control--auto:has(.dk-field, .dk-select) {
  inline-size: clamp(260px, 34cqi, 420px);
  max-inline-size: 100%;
}

.dk-setting-row__control--xs {
  inline-size: 148px;
}

.dk-setting-row__control--sm {
  inline-size: 184px;
}

.dk-setting-row__control--md {
  inline-size: 248px;
}

.dk-setting-row__control--lg {
  inline-size: 320px;
}

.dk-setting-row__control--full,
.dk-setting-row--stacked .dk-setting-row__control {
  flex: 1 1 auto;
  inline-size: 100%;
}

@media (max-width: 720px) {
  .dk-setting-row--horizontal {
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
  }

  .dk-setting-row__info {
    flex: none;
  }

  .dk-setting-row__control-wrap {
    justify-content: flex-start;
  }

  .dk-setting-row__control--xs,
  .dk-setting-row__control--sm,
  .dk-setting-row__control--md,
  .dk-setting-row__control--lg,
  .dk-setting-row__control--auto:has(.dk-field, .dk-select) {
    inline-size: 100%;
  }
}
</style>
