<script setup lang="ts">
import DkButton from './DkButton.vue'
import DkIcon from './DkIcon.vue'

withDefaults(
  defineProps<{
    icon?: string
    title: string
    description?: string
    actionLabel?: string
  }>(),
  {
    icon: 'folder',
  },
)

defineEmits<{
  action: []
}>()
</script>

<template>
  <div class="dk-empty">
    <div class="dk-empty__icon" aria-hidden="true">
      <DkIcon :name="icon" :size="24" />
    </div>
    <p class="dk-empty__title">{{ title }}</p>
    <p v-if="description" class="dk-empty__desc">{{ description }}</p>
    <slot />
    <DkButton v-if="actionLabel" variant="tonal" size="sm" @click="$emit('action')">
      {{ actionLabel }}
    </DkButton>
  </div>
</template>

<style scoped>
.dk-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: clamp(22px, 4vh, 46px) 18px;
  min-width: 0;
  overflow-wrap: anywhere;
  gap: 8px;
  text-align: center;
}

.dk-empty__icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 48px;
  height: 48px;
  border-radius: var(--dk-radius-xl);
  background: color-mix(in srgb, var(--md-sys-color-secondary-container) 72%, transparent);
  color: var(--md-sys-color-on-secondary-container);
}

.dk-empty__title {
  margin: 4px 0 0;
  font-size: var(--dk-text-subhead);
  font-weight: var(--dk-weight-semibold);
  color: var(--md-sys-color-on-surface);
}

.dk-empty__desc {
  margin: 0 0 6px;
  font-size: var(--dk-text-sm);
  color: var(--md-sys-color-on-surface-variant);
  max-width: 48ch;
  text-wrap: pretty;
}
</style>
