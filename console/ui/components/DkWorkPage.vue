<script setup lang="ts">
withDefaults(
  defineProps<{
    title: string
    description: string
    wide?: boolean
  }>(),
  { wide: false },
)
</script>

<template>
  <div class="dk-work-page" :class="{ 'dk-work-page--wide': wide }">
    <header class="dk-work-page__heading">
      <div class="dk-work-page__intro">
        <h1>{{ title }}</h1>
        <p>{{ description }}</p>
      </div>
      <div v-if="$slots.actions" class="dk-work-page__actions"><slot name="actions" /></div>
    </header>
    <slot />
  </div>
</template>

<style scoped>
.dk-work-page {
  display: flex;
  flex-direction: column;
  flex: 1 0 auto;
  inline-size: 100%;
  max-inline-size: var(--dk-page-max-width, 1180px);
  margin-inline: auto;
  min-inline-size: 0;
  gap: var(--dk-layout-gap, 18px);
}
.dk-work-page--wide {
  max-inline-size: var(--dk-page-max-width-wide, 1380px);
}
.dk-work-page__heading {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 12px 20px;
  padding-block: 4px 8px;
}
.dk-work-page__intro { min-width: 0; flex: 1 1 20rem; }
.dk-work-page__intro h1 {
  margin: 0;
  font-size: var(--dk-text-display, clamp(1.52rem, 1.24rem + 0.68vw, 1.98rem));
  letter-spacing: -.032em;
  line-height: var(--dk-leading-tight, 1.2);
  font-weight: var(--dk-weight-bold, 700);
  text-wrap: balance;
}
.dk-work-page__intro p {
  margin: 6px 0 0;
  max-inline-size: 76ch;
  color: var(--md-sys-color-on-surface-variant);
  line-height: 1.5;
  text-wrap: pretty;
}
.dk-work-page__actions {
  min-width: 0;
  max-width: 100%;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  --dk-button-height: var(--dk-control-height);
}
.dk-work-page__actions :slotted(div) {
  max-width: 100%;
  min-width: 0;
  flex-wrap: wrap;
}
</style>
