<script setup lang="ts">
import DkIcon from '../components/DkIcon.vue'

withDefaults(
  defineProps<{
    title?: string
    description?: string
    icon?: string
    variant?: 'card' | 'inset' | 'plain'
  }>(),
  {
    variant: 'card',
  },
)
</script>

<template>
  <section class="dk-setting-group" :class="`dk-setting-group--${variant}`">
    <header v-if="title || description || $slots.actions" class="dk-setting-group__header">
      <div class="dk-setting-group__heading">
        <div v-if="title" class="dk-setting-group__title-row">
          <span v-if="icon" class="dk-setting-group__icon" aria-hidden="true">
            <DkIcon :name="icon" :size="16" />
          </span>
          <h3 class="dk-setting-group__title">{{ title }}</h3>
          <slot name="badge" />
        </div>
        <p v-if="description" class="dk-setting-group__desc">{{ description }}</p>
      </div>
      <div v-if="$slots.actions" class="dk-setting-group__actions">
        <slot name="actions" />
      </div>
    </header>

    <div class="dk-setting-group__body">
      <slot />
    </div>
  </section>
</template>

<style scoped>
.dk-setting-group {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-inline-size: 0;
}

.dk-setting-group--card {
  background: var(--dk-surface-card);
  border-radius: var(--dk-radius-xl);
  box-shadow: var(--dk-shadow-card);
  padding: var(--dk-card-pad-lg, 20px 22px);
}

.dk-setting-group--inset {
  background: var(--dk-surface-subtle);
  border-radius: var(--dk-radius-lg);
  padding: var(--dk-card-pad-md, 16px 18px);
}

.dk-setting-group__header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 16px;
}

.dk-setting-group__heading {
  display: flex;
  flex-direction: column;
  gap: 4px;
  flex: 1 1 220px;
  min-inline-size: 0;
}

.dk-setting-group__title-row {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.dk-setting-group__icon {
  display: inline-grid;
  place-items: center;
  width: 26px;
  height: 26px;
  border-radius: var(--dk-radius-sm);
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-primary);
  flex-shrink: 0;
}

.dk-setting-group__title {
  margin: 0;
  font-size: var(--dk-text-md);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface);
  letter-spacing: var(--dk-tracking-tight);
}

.dk-setting-group__desc {
  margin: 0;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
  line-height: var(--dk-leading-normal);
  max-inline-size: 74ch;
  text-wrap: pretty;
}

.dk-setting-group__actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
  flex-shrink: 0;
}

.dk-setting-group__body {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-inline-size: 0;
}

.dk-setting-group__body:has(> .dk-setting-row) {
  gap: 0;
}
</style>
