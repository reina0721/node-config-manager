<script setup lang="ts">
export interface DkKeyValueItem {
  key: string
  label: string
  value?: string | number | null
  mono?: boolean
  tabular?: boolean
}

withDefaults(
  defineProps<{
    items?: readonly DkKeyValueItem[]
    columns?: 1 | 2 | 3
    surface?: 'subtle' | 'plain'
  }>(),
  {
    items: () => [],
    columns: 1,
    surface: 'subtle',
  },
)

function displayValue(val: string | number | null | undefined): string {
  if (val === null || val === undefined || val === '') return '—'
  return String(val)
}
</script>

<template>
  <dl
    class="dk-kv"
    :class="[
      `dk-kv--cols-${columns}`,
      `dk-kv--${surface}`,
    ]"
  >
    <template v-if="items.length > 0">
      <div v-for="item in items" :key="item.key" class="dk-kv__item">
        <dt class="dk-kv__label">{{ item.label }}</dt>
        <dd
          class="dk-kv__value"
          :class="{
            'dk-kv__value--mono': item.mono,
            'dk-tabular': item.tabular || item.mono,
          }"
        >
          <slot :name="`value-${item.key}`" :item="item">
            <span>{{ displayValue(item.value) }}</span>
          </slot>
          <slot :name="`action-${item.key}`" :item="item" />
        </dd>
      </div>
    </template>
    <slot v-else />
  </dl>
</template>

<style scoped>
.dk-kv {
  margin: 0;
  display: grid;
  gap: var(--dk-space-2, 8px);
  min-inline-size: 0;
}

.dk-kv--cols-1 {
  grid-template-columns: minmax(0, 1fr);
}

.dk-kv--cols-2 {
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr));
}

.dk-kv--cols-3 {
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 180px), 1fr));
}

.dk-kv__item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--dk-space-3, 12px);
  min-inline-size: 0;
}

.dk-kv--cols-2 .dk-kv__item,
.dk-kv--cols-3 .dk-kv__item {
  flex-direction: column;
  align-items: flex-start;
  justify-content: flex-start;
  gap: 3px;
}

.dk-kv--subtle .dk-kv__item {
  padding: 10px 14px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}

.dk-kv--plain .dk-kv__item {
  padding: 4px 0;
}

.dk-kv__label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface-variant);
  flex-shrink: 0;
}

.dk-kv__value {
  margin: 0;
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: var(--dk-space-2, 8px);
  min-inline-size: 0;
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface);
  overflow-wrap: anywhere;
}

.dk-kv--cols-2 .dk-kv__value,
.dk-kv--cols-3 .dk-kv__value {
  justify-content: flex-start;
}

.dk-kv__value--mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
}
</style>
