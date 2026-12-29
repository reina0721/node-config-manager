<script setup lang="ts">
import { computed, useAttrs, useId } from 'vue'
import { vRipple } from '../motion-ripple/directive.ts'
import { isNestedAction } from '../motion-ripple/press.ts'

defineOptions({ inheritAttrs: false })
const props = withDefaults(
  defineProps<{
    href?: string
    interactive?: boolean
    padding?: 'none' | 'sm' | 'md' | 'lg'
    level?: 1 | 2
    tone?: 'surface' | 'low'
  }>(),
  {
    interactive: false,
    padding: 'md',
    level: 1,
    tone: 'surface',
  },
)

const emit = defineEmits<{ click: [event: MouseEvent] }>()
const attrs = useAttrs()
const contentId = useId()
const actionable = computed(() => Boolean(props.href || props.interactive))

function actionAttrs() {
  return Object.fromEntries(Object.entries(attrs).filter(([key]) => key !== 'class' && key !== 'style'))
}

function onShellClick(event: MouseEvent) {
  if (!actionable.value && !isNestedAction(event, event.currentTarget as HTMLElement)) emit('click', event)
}
</script>

<template>
  <section
    v-bind="actionable ? { class: attrs.class, style: attrs.style } : attrs"
    class="dk-elevated-card"
    :class="[
      `dk-elevated-card--pad-${props.padding}`,
      `dk-elevated-card--tone-${props.tone}`,
      `dk-elevated-card--lvl-${props.level}`,
      { 'dk-elevated-card--interactive': actionable },
    ]"
    @click="onShellClick"
  >
    <template v-if="actionable">
      <component
        :is="href ? 'a' : 'button'"
        v-bind="actionAttrs()"
        v-ripple
        class="dk-elevated-card__action dk-press-row"
        :href="href"
        :type="href ? undefined : 'button'"
        :aria-labelledby="attrs['aria-labelledby'] ?? (attrs['aria-label'] ? undefined : contentId)"
        @click="emit('click', $event)"
      />
      <div :id="contentId" class="dk-elevated-card__content"><slot /></div>
    </template>
    <slot v-else />
  </section>
</template>

<style scoped>
.dk-elevated-card {
  position: relative;
  min-inline-size: 0;
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  color: var(--md-sys-color-on-surface);
  text-decoration: none;
  text-align: inherit;
  font: inherit;
  border: none;
  box-shadow: var(--dk-shadow-card);
}

.dk-elevated-card--lvl-2 {
  box-shadow: var(--dk-shadow-card-hover);
}

.dk-elevated-card--tone-low {
  background: var(--dk-surface-subtle);
}

.dk-elevated-card--pad-none {
  padding: 0;
}

.dk-elevated-card--pad-sm {
  padding: var(--dk-card-pad-sm, 12px 14px);
}

.dk-elevated-card--pad-md {
  padding: var(--dk-card-pad-md, 16px 18px);
}

.dk-elevated-card--pad-lg {
  padding: var(--dk-card-pad-lg, 20px 22px);
}

.dk-elevated-card--interactive {
  isolation: isolate;
  transition:
    translate 150ms var(--dk-ease-out-smooth),
    scale 100ms var(--dk-ease-out-max),
    box-shadow 150ms var(--dk-ease-out-smooth);
}
.dk-elevated-card__action {
  position: absolute;
  inset: 0;
  z-index: -1;
  width: 100%;
  height: 100%;
  padding: 0;
  border: none;
  border-radius: inherit;
  background: transparent;
  color: inherit;
  cursor: pointer;
}
.dk-elevated-card__content {
  display: contents;
  pointer-events: none;
}
.dk-elevated-card__content :deep(:is(a[href], :enabled, :disabled, label, summary, [tabindex], [contenteditable="true"], [role="button"], [role="link"], [role="switch"], [role="checkbox"], [role="radio"], [role="combobox"], audio[controls], video[controls], [data-dk-ripple-host], .dk-press-actuator, .dk-press-row, .dk-press-nav, .dk-btn, .dk-icon-btn)) {
  pointer-events: auto;
}
.dk-elevated-card:has(> .dk-elevated-card__action:focus-visible) {
  box-shadow: var(--dk-shadow-card-hover);
}
@media (hover: hover) {
  .dk-elevated-card:has(> .dk-elevated-card__action:hover:not([data-dk-pressed])) {
    translate: 0 var(--dk-action-hover-offset);
    box-shadow: var(--dk-shadow-card-hover);
  }
}
.dk-elevated-card:has(> .dk-elevated-card__action[data-dk-pressed]) {
  translate: 0;
  scale: var(--dk-action-pressed-scale);
  box-shadow: var(--dk-shadow-card);
}
.dk-elevated-card__action[data-dk-pressed] {
  scale: none;
}
@media (forced-colors: active) {
  .dk-elevated-card {
    border: 1px solid CanvasText;
  }
}
</style>
