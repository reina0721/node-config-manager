<script setup lang="ts">
import { computed } from 'vue'
import { useUiPreferences } from '../components/preference-context.ts'
import DkLinearProgress from '../feedback/DkLinearProgress.vue'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

const props = withDefaults(
  defineProps<{
    title?: string
    description?: string
    surface?: 'card' | 'low' | 'subtle' | 'plain'
    padding?: 'none' | 'sm' | 'md' | 'lg'
    gap?: 'sm' | 'md' | 'lg'
    busy?: boolean
    showProgress?: boolean
  }>(),
  {
    title: undefined,
    description: undefined,
    surface: 'card',
    padding: 'md',
    gap: 'md',
    busy: false,
    showProgress: false,
  },
)

const prefs = useUiPreferences()
const veiled = computed(
  () =>
    Boolean(props.busy)
    && !prefs.reducedMotion.value
    && !isReducedMotionActive()
    && prefs.loadingStyle.value === 'veil',
)
</script>

<template>
  <section
    class="dk-section"
    :class="[
      `dk-section--${surface}`,
      `dk-section--pad-${padding}`,
      `dk-section--gap-${gap}`,
      { 'dk-section--veiled': veiled },
    ]"
    :aria-busy="busy || undefined"
  >
    <DkLinearProgress v-if="showProgress" :active="Boolean(busy)" attached="top" />

    <header
      v-if="title || description || $slots.header || $slots.actions"
      class="dk-section__header"
    >
      <div class="dk-section__heading">
        <slot name="header">
          <h3 v-if="title" class="dk-section__title">{{ title }}</h3>
          <p v-if="description" class="dk-section__desc">{{ description }}</p>
        </slot>
      </div>
      <div v-if="$slots.actions" class="dk-section__actions">
        <slot name="actions" />
      </div>
    </header>

    <div class="dk-section__body">
      <slot />
    </div>

    <footer v-if="$slots.footer" class="dk-section__footer">
      <slot name="footer" />
    </footer>
  </section>
</template>

<style scoped>
.dk-section {
  position: relative;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  min-inline-size: 0;
  color: var(--md-sys-color-on-surface);
}

.dk-section--card {
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
}

.dk-section--low {
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-subtle);
}

.dk-section--subtle {
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}

.dk-section--plain {
  background: transparent;
}

.dk-section--pad-none {
  padding: 0;
}

.dk-section--pad-sm {
  padding: var(--dk-card-pad-sm, 12px 14px);
}

.dk-section--pad-md {
  padding: var(--dk-card-pad-md, 16px 18px);
}

.dk-section--pad-lg {
  padding: var(--dk-card-pad-lg, 20px 22px);
}

.dk-section--gap-sm,
.dk-section--gap-sm > .dk-section__body {
  gap: var(--dk-space-2, 8px);
}

.dk-section--gap-md,
.dk-section--gap-md > .dk-section__body {
  gap: var(--dk-space-3, 12px);
}

.dk-section--gap-lg,
.dk-section--gap-lg > .dk-section__body {
  gap: var(--dk-space-4, 16px);
}

.dk-section__header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: var(--dk-space-2, 8px) var(--dk-space-4, 16px);
  min-inline-size: 0;
}

.dk-section__heading {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-inline-size: 0;
  flex: 1 1 14rem;
}

.dk-section__title {
  margin: 0;
  font-size: var(--dk-text-subhead);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface);
}

.dk-section__desc {
  margin: 0;
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-normal);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-section__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--dk-space-2, 8px);
  min-inline-size: 0;
}

.dk-section__body {
  display: flex;
  flex-direction: column;
  min-inline-size: 0;
  transition: opacity var(--dk-duration-fast, 155ms) var(--dk-ease-out-smooth);
}

.dk-section--veiled > .dk-section__body {
  opacity: 0.56;
}

.dk-section__footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: var(--dk-space-2, 8px);
}

@media (forced-colors: active) {
  .dk-section--card,
  .dk-section--low,
  .dk-section--subtle {
    border: 1px solid CanvasText;
  }
}
</style>
