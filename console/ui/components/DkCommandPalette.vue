<script setup lang="ts">
import { overlayPortalTarget, notifyOverlayPortalChanged } from '../overlays-adapter/portal-target.ts'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import { vRipple } from '../motion-ripple/directive.ts'
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import {
  DialogContent,
  DialogOverlay,
  DialogPortal,
  DialogRoot,
  DialogTitle,
  markOverlayFocusRestorationWindow,
} from '../overlays-adapter/index.ts'
import DkBadge from './DkBadge.vue'
import DkField from './DkField.vue'
import DkFieldAction from './DkFieldAction.vue'
import DkIcon from './DkIcon.vue'
import DkKbd from '../typography/DkKbd.vue'

export interface DkPaletteCommand {
  id: string
  label: string
  group?: string
  icon?: string
  keywords?: string[]
  shortcut?: string
  highSec?: boolean
}

const props = withDefaults(
  defineProps<{
    open: boolean
    commands: DkPaletteCommand[]
    placeholder?: string
    label?: string
    executeLabel?: string
    clearLabel?: string
    syntaxLabel?: string
    syntaxExamples?: readonly { query: string; label: string }[]
    jumpLabel?: (query: string) => string
    canQuickJump?: (query: string) => boolean
    highSecLabel?: string
    emptyText?: string
  }>(),
  {
    label: undefined,
    executeLabel: undefined,
    clearLabel: undefined,
    syntaxLabel: undefined,
    highSecLabel: undefined,
    emptyText: undefined,
  },
)

const emit = defineEmits<{
  'update:open': [value: boolean]
  select: [command: DkPaletteCommand]
  'quick-jump': [rawQuery: string]
}>()

const query = ref('')
const labels = useControlLabels()
const activeIdx = ref(0)
const inputRef = ref<InstanceType<typeof DkField> | null>(null)
const list = ref<HTMLElement | null>(null)
const portal = ref<HTMLElement | string>('body')
let composing = false
let compositionEndedAt = -Infinity

watch(() => props.open, (opened, wasOpen) => {
  notifyOverlayPortalChanged()
  if (!opened) {
    if (wasOpen) markOverlayFocusRestorationWindow()
    return
  }
  if (typeof document === 'undefined') return
  query.value = ''
  activeIdx.value = 0
  composing = false
  compositionEndedAt = -Infinity
  portal.value = overlayPortalTarget(document.activeElement)
}, { immediate: true })

onBeforeUnmount(() => {
  notifyOverlayPortalChanged()
})

function focusSearch() {
  void inputRef.value?.focus()
}

const isEntityQuickJump = computed(() => Boolean(props.canQuickJump?.(query.value)))

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  if (!q) return props.commands.slice(0, 30)
  return props.commands
    .filter(cmd => {
      if (cmd.label.toLowerCase().includes(q)) return true
      if (cmd.group?.toLowerCase().includes(q)) return true
      return cmd.keywords?.some(k => k.toLowerCase().includes(q)) ?? false
    })
    .slice(0, 30)
})

watch(filtered, () => {
  activeIdx.value = 0
  if (list.value) list.value.scrollTop = 0
})

const results = computed<DkPaletteCommand[]>(() => isEntityQuickJump.value
  ? [{ id: 'entity-quick-jump', icon: 'zap', label: props.jumpLabel?.(query.value.trim()) ?? query.value.trim() }, ...filtered.value]
  : filtered.value)
const optionCount = computed(() => results.value.length)

function isComposing(ev: KeyboardEvent) {
  // Some IMEs finish composition immediately before dispatching the confirming Enter.
  return composing || ev.isComposing || ev.keyCode === 229 || ev.timeStamp - compositionEndedAt < 16
}

function finishComposition(event: CompositionEvent) {
  composing = false
  compositionEndedAt = event.timeStamp
}

function moveSelection(ev: KeyboardEvent, delta: number) {
  if (!optionCount.value || isComposing(ev)) return
  ev.preventDefault()
  activeIdx.value = (activeIdx.value + delta + optionCount.value) % optionCount.value
  const item = list.value?.children[activeIdx.value]
  item?.scrollIntoView({ block: 'nearest' })
  if (list.value?.contains(ev.target as Node)) item?.querySelector<HTMLElement>('.dk-palette__item')?.focus()
}

function jump() {
  emit('quick-jump', query.value.trim())
  emit('update:open', false)
}

function chooseResult(index = activeIdx.value) {
  if (!optionCount.value || composing) return
  if (isEntityQuickJump.value && index === 0) {
    jump()
    return
  }
  const command = results.value[index]
  if (command) choose(command)
}

function onEnter(event: KeyboardEvent) {
  if (isComposing(event) || !event.composedPath().some(node => node instanceof HTMLInputElement)) return
  event.preventDefault()
  chooseResult()
}

function onEscape(event: KeyboardEvent) {
  event.stopPropagation()
  if (isComposing(event)) return
  event.preventDefault()
  emit('update:open', false)
}

function choose(cmd: DkPaletteCommand) {
  emit('select', cmd)
  emit('update:open', false)
}
</script>

<template>
  <DialogRoot :open="open" @update:open="v => emit('update:open', v)">
    <DialogPortal :to="portal">
      <DialogOverlay class="dk-palette__overlay" />
      <DialogContent
        class="dk-palette__content"
        data-dk-modal-surface="palette"
        data-dk-modal-tier="palette"
        :aria-describedby="undefined"
        @keydown.esc="onEscape"
        @open-auto-focus="event => { event.preventDefault(); nextTick(focusSearch) }"
        @close-auto-focus="markOverlayFocusRestorationWindow()"
      >
        <DialogTitle class="sr-only">{{ label ?? labels.paletteSearch }}</DialogTitle>
        <div class="dk-palette__input-wrap">
          <DkField
            ref="inputRef"
            v-model="query"
            type="search"
            appearance="search"
            class="dk-palette__input"
            :label="label ?? labels.paletteSearch"
            :placeholder="placeholder"
            :clear-label="clearLabel ?? labels.paletteClear"
            @keydown.down="moveSelection($event, 1)"
            @keydown.up="moveSelection($event, -1)"
            @compositionstart="composing = true"
            @compositionend="finishComposition"
            @keydown.enter="onEnter"
          >
            <template #trailing>
              <DkFieldAction
                class="dk-palette__execute" primary icon="search" :label="executeLabel ?? labels.paletteExecute"
                :disabled="optionCount === 0" @click="chooseResult()"
              />
            </template>
          </DkField>
        </div>

        <div
          ref="list" class="dk-palette__list" role="list"
          @keydown.down="moveSelection($event, 1)" @keydown.up="moveSelection($event, -1)"
        >
          <div v-for="(cmd, idx) in results" :key="cmd.id" role="listitem">
            <button
              v-ripple type="button"
              class="dk-palette__item dk-press-row"
              :class="{ 'dk-palette__item--active': activeIdx === idx }"
              :aria-current="activeIdx === idx ? 'true' : undefined"
              :tabindex="activeIdx === idx ? 0 : -1"
              @pointermove="activeIdx = idx"
              @focus="activeIdx = idx"
              @click="chooseResult(idx)"
            >
              <span class="dk-palette__item-icon"><DkIcon :name="cmd.icon ?? 'command'" :size="17" /></span>
              <span class="dk-palette__item-copy">
                <span class="dk-palette__item-label">{{ cmd.label }}</span>
                <span v-if="cmd.group && cmd.group !== cmd.label" class="dk-palette__item-group">{{ cmd.group }}</span>
              </span>
              <span v-if="cmd.highSec || cmd.shortcut" class="dk-palette__item-meta">
                <DkBadge v-if="cmd.highSec" tone="warning" icon="lock" size="sm">{{ highSecLabel ?? labels.paletteHighSec }}</DkBadge>
                <DkKbd v-if="cmd.shortcut" size="xs">{{ cmd.shortcut }}</DkKbd>
              </span>
            </button>
          </div>
        </div>
        <div v-if="optionCount === 0" role="status" class="dk-palette__empty">{{ emptyText ?? labels.paletteEmpty }}</div>
        <footer class="dk-palette__footer">
          <details v-if="syntaxExamples?.length" class="dk-palette__syntax">
            <summary>{{ syntaxLabel ?? labels.paletteSyntax }}</summary>
            <dl>
              <template v-for="example in syntaxExamples" :key="example.query">
                <dt><code>{{ example.query }}</code></dt>
                <dd>{{ example.label }}</dd>
              </template>
            </dl>
          </details>
          <button v-ripple type="button" class="dk-palette__dismiss dk-press-actuator" :aria-label="labels.close" @click="emit('update:open', false)">
            <DkKbd size="xs">Esc</DkKbd>
          </button>
        </footer>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>

<style scoped>
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
}

.dk-palette__overlay {
  position: fixed;
  inset: 0;
  z-index: var(--dk-z-palette-backdrop, 940);
  background: color-mix(in srgb, var(--md-sys-color-scrim, #000000) 36%, transparent);
  backdrop-filter: blur(4px);
}
.dk-palette__overlay[data-state='open'] { animation: dk-palette-scrim var(--dk-duration-fast, 150ms) var(--dk-ease-out-smooth); }
.dk-palette__overlay[data-state='closed'] {
  pointer-events: none;
  animation: dk-palette-scrim-out var(--dk-duration-micro, 110ms) var(--dk-ease-exit) forwards;
}

.dk-palette__content {
  position: fixed;
  top: clamp(14px, 11dvh, 104px);
  inset-inline: 0;
  margin-inline: auto;
  z-index: var(--dk-z-palette, 950);
  display: flex;
  flex-direction: column;
  width: min(600px, calc(100vw - 24px));
  max-height: calc(100dvh - clamp(14px, 11dvh, 104px) - 12px);
  border-radius: var(--dk-radius-xl);
  background: var(--dk-surface-overlay);
  color: var(--md-sys-color-on-surface);
  box-shadow: var(--dk-shadow-overlay);
  overflow: hidden;
}

.dk-palette__content[data-state='open'] { animation: dk-palette-appear var(--dk-duration-base, 185ms) var(--dk-ease-out-smooth); }
.dk-palette__content[data-state='closed'] {
  pointer-events: none;
  animation: dk-palette-appear-out var(--dk-duration-micro, 110ms) var(--dk-ease-exit) forwards;
}
@keyframes dk-palette-scrim { from { opacity: 0; } to { opacity: 1; } }
@keyframes dk-palette-scrim-out { from { opacity: 1; } to { opacity: 0; } }
@keyframes dk-palette-appear {
  from {
    opacity: 0;
  }
  to {
    opacity: 1;
  }
}
@keyframes dk-palette-appear-out {
  from {
    opacity: 1;
  }
  to {
    opacity: 0;
  }
}

.dk-palette__input-wrap {
  flex: none;
  --dk-search-field-radius: 0px;
}

.dk-palette__input { inline-size: 100%; min-inline-size: 0; }

.dk-palette__list {
  max-height: min(54dvh, 440px);
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  padding: 8px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.dk-palette__list:empty { display: none; }
.dk-palette__footer {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 14px;
  overflow: auto;
  max-block-size: min(36dvh, 15rem);
  background: var(--dk-surface-subtle);
  color: var(--md-sys-color-on-surface-variant);
}
.dk-palette__syntax { font-size: var(--dk-text-xs); }
.dk-palette__syntax summary { cursor: pointer; }
.dk-palette__syntax summary:focus-visible { outline: 2px solid var(--md-sys-color-primary); outline-offset: 3px; }
.dk-palette__syntax dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 10px 0 0; }
.dk-palette__syntax dd { margin: 0; overflow-wrap: anywhere; }
.dk-palette__dismiss { margin-inline-start: auto; flex: none; border: 0; padding: 3px; background: transparent; color: inherit; cursor: pointer; }
.dk-palette__dismiss:focus-visible, .dk-palette__item:focus-visible { outline: 2px solid var(--md-sys-color-primary); outline-offset: -2px; }

.dk-palette__item {
  display: grid;
  grid-template-columns: 30px minmax(0, 1fr) auto;
  align-items: center;
  column-gap: 10px;
  width: 100%;
  min-block-size: 44px;
  padding: 8px 12px;
  border: 0;
  border-radius: var(--dk-radius-md);
  background: transparent;
  color: var(--md-sys-color-on-surface);
  text-align: start;
  font: inherit;
  cursor: pointer;
}
.dk-palette__item--active {
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-on-primary-container);
}
.dk-palette__item-icon { display: grid; place-items: center; inline-size: 30px; block-size: 30px; color: var(--md-sys-color-on-surface-variant); }
.dk-palette__item--active .dk-palette__item-icon { color: var(--md-sys-color-primary); }
.dk-palette__item-copy { min-inline-size: 0; display: grid; gap: 2px; overflow-wrap: anywhere; }
.dk-palette__item-label { font-size: var(--dk-text-base); line-height: var(--dk-leading-snug); font-weight: var(--dk-weight-semibold); }
.dk-palette__item-meta { display: flex; flex-wrap: wrap; gap: 4px; justify-content: flex-end; }

.dk-palette__item-group {
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-snug);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-palette__empty {
  padding: 26px 16px;
  text-align: start;
  font-size: var(--dk-text-body);
  color: var(--md-sys-color-on-surface-variant);
}
@media (max-width: 440px) {
  .dk-palette__item { grid-template-columns: 24px minmax(0, 1fr); column-gap: 8px; padding-inline: 10px; }
  .dk-palette__item-icon { inline-size: 24px; }
  .dk-palette__item-meta { grid-column: 2; justify-content: flex-start; margin-block-start: 4px; }
}
</style>
