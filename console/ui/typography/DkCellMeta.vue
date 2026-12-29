<script setup lang="ts">
withDefaults(
  defineProps<{
    primary: string
    secondary?: string | number | null
    monoSecondary?: boolean
    tabular?: boolean
    truncate?: boolean
  }>(),
  {
    secondary: undefined,
    monoSecondary: false,
    tabular: false,
    truncate: true,
  },
)
</script>

<template>
  <div class="dk-cell-meta" :class="{ 'dk-tabular': tabular }">
    <div v-if="$slots.leading" class="dk-cell-meta__leading">
      <slot name="leading" />
    </div>
    <div class="dk-cell-meta__body">
      <div class="dk-cell-meta__head">
        <strong class="dk-cell-meta__primary" :class="{ 'dk-cell-meta__truncate': truncate }">
          {{ primary }}
        </strong>
        <slot name="badge" />
      </div>
      <div
        v-if="$slots.secondary || (secondary !== undefined && secondary !== null && secondary !== '')"
        class="dk-cell-meta__secondary"
        :class="{
          'dk-cell-meta__secondary--mono': monoSecondary,
          'dk-cell-meta__truncate': truncate,
        }"
      >
        <slot name="secondary">{{ secondary }}</slot>
      </div>
    </div>
  </div>
</template>

<style scoped>
.dk-cell-meta {
  display: flex;
  align-items: center;
  gap: var(--dk-space-2, 8px);
  min-inline-size: 0;
  max-inline-size: 100%;
}

.dk-cell-meta__leading {
  flex: none;
  display: inline-flex;
  align-items: center;
}

.dk-cell-meta__body {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-inline-size: 0;
  flex: 1 1 auto;
}

.dk-cell-meta__head {
  display: flex;
  align-items: center;
  gap: 6px;
  min-inline-size: 0;
}

.dk-cell-meta__primary {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface);
}

.dk-cell-meta__secondary {
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-cell-meta__secondary--mono {
  font-family: var(--dk-font-mono);
}

.dk-cell-meta__truncate {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
