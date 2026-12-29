<script setup lang="ts">
import './calendar.css'
import { overlayPortalTarget } from '../overlays-adapter/portal-target.ts'
import { computed, ref, shallowRef, watch } from 'vue'
import { getLocalTimeZone, type DateValue } from '@internationalized/date'
import {
  DateRangePickerRoot, DateRangePickerTrigger, DateRangePickerContent, DateRangePickerField, DateRangePickerInput,
  DateRangePickerCalendar, DateRangePickerHeading, DateRangePickerPrev, DateRangePickerNext, DateRangePickerGrid,
  DateRangePickerGridHead, DateRangePickerGridRow, DateRangePickerHeadCell, DateRangePickerGridBody,
  DateRangePickerCell, DateRangePickerCellTrigger, getCalendarLabels, markOverlayFocusRestorationWindow, useLocale,
} from '../overlays-adapter/index.ts'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import { vRipple } from '../motion-ripple/directive.ts'
import { readDateValue } from './date-field.ts'
import DkIcon from './DkIcon.vue'
import DkButton from './DkButton.vue'

const props = defineProps<{
  from: string; to: string; label: string; fromLabel: string; toLabel: string
  disabled?: boolean; min?: string; max?: string
}>()
const emit = defineEmits<{ 'update:from': [value: string]; 'update:to': [value: string] }>()
type Range = { start: DateValue | undefined; end: DateValue | undefined }
const edges = ['start', 'end'] as const
const locale = useLocale()
const labels = computed(() => getCalendarLabels(locale.value))
const actions = useControlLabels()
const root = ref<HTMLElement>()
const portal = ref<HTMLElement | string>('body')
const open = ref(false)
const read = (raw?: string) => readDateValue(raw, 'date')
const saved = computed<Range>(() => ({ start: read(props.from), end: read(props.to) }))
const minimum = computed(() => read(props.min)), maximum = computed(() => read(props.max))
const draft = shallowRef<Range>(saved.value)
const applicable = computed(() => {
  const { start, end } = draft.value
  return start && end && start.compare(end) <= 0 && (!minimum.value || start.compare(minimum.value) >= 0) &&
    (!maximum.value || end.compare(maximum.value) <= 0)
})
const caption = computed(() => {
  const { start, end } = saved.value
  if (!start || !end) return props.label
  const fmt = new Intl.DateTimeFormat(locale.value, { year: 'numeric', month: 'short', day: 'numeric' })
  const zone = getLocalTimeZone()
  return start.compare(end) <= 0 ? fmt.formatRange(start.toDate(zone), end.toDate(zone)) : props.label
})
function setOpen(next: boolean) {
  if (next && props.disabled) return
  if (next) {
    draft.value = saved.value
    portal.value = overlayPortalTarget(root.value)
  } else if (open.value) {
    markOverlayFocusRestorationWindow()
  }
  open.value = next
}
function commit(clear = false) {
  if (props.disabled || (!clear && !applicable.value)) return
  emit('update:from', clear ? '' : draft.value.start!.toString())
  emit('update:to', clear ? '' : draft.value.end!.toString())
  setOpen(false)
}
watch(() => props.disabled, disabled => { if (disabled) setOpen(false) })
</script>

<template>
  <div ref="root" class="dk-date-range">
    <DateRangePickerRoot
      :open="open" :model-value="draft" :locale="locale" :disabled="disabled"
      :min-value="minimum" :max-value="maximum" granularity="day" prevent-deselect
      @update:open="setOpen" @update:model-value="draft = $event"
    >
      <DateRangePickerTrigger as-child>
        <button
          v-ripple="!disabled"
          type="button"
          class="dk-range-trigger dk-press-row"
          :disabled="disabled || undefined"
          :aria-label="[label, caption].filter((s, i, a) => a.indexOf(s) === i).join(' · ')"
        >
          <DkIcon name="calendar-days" :size="17" /><span>{{ caption }}</span><DkIcon name="chevron-down" :size="14" />
        </button>
      </DateRangePickerTrigger>
      <DateRangePickerContent
        class="dk-date-calendar dk-range-calendar" :portal="{ to: portal }" align="start" :side-offset="6" :collision-padding="8"
        :aria-label="label" @keydown.esc.stop.prevent="setOpen(false)"
      >
        <DateRangePickerField v-slot="{ segments }" class="dk-range-fields" :aria-label="label">
          <div v-for="edge in edges" :key="edge" class="dk-range-field">
            <span class="dk-date-label">{{ edge === 'start' ? fromLabel : toLabel }}</span>
            <span class="dk-date-segments">
              <DateRangePickerInput
                v-for="(segment, i) in segments[edge]" :key="segment.part + i" :part="segment.part" :type="edge"
              >{{ segment.value }}</DateRangePickerInput>
            </span>
          </div>
        </DateRangePickerField>
        <DateRangePickerCalendar v-slot="{ grid, weekDays }">
          <div class="dk-date-header">
            <DateRangePickerHeading class="dk-date-heading" aria-live="polite" />
            <DateRangePickerPrev v-ripple class="dk-date-action dk-press-actuator" :aria-label="labels.previous"><DkIcon name="chevron-left" :size="17" /></DateRangePickerPrev>
            <DateRangePickerNext v-ripple class="dk-date-action dk-press-actuator" :aria-label="labels.next"><DkIcon name="chevron-right" :size="17" /></DateRangePickerNext>
          </div>
          <DateRangePickerGrid v-for="month in grid" :key="month.value.toString()" class="dk-date-grid">
            <DateRangePickerGridHead>
              <DateRangePickerGridRow>
                <DateRangePickerHeadCell v-for="(day, i) in weekDays" :key="i">{{ day }}</DateRangePickerHeadCell>
              </DateRangePickerGridRow>
            </DateRangePickerGridHead>
            <DateRangePickerGridBody>
              <DateRangePickerGridRow v-for="week in month.rows" :key="week[0]!.toString()">
                <DateRangePickerCell v-for="day in week" :key="day.toString()" :date="day">
                  <DateRangePickerCellTrigger v-slot="{ dayValue }" v-ripple :day="day" :month="month.value" class="dk-date-day dk-press-actuator">
                    {{ dayValue }}
                  </DateRangePickerCellTrigger>
                </DateRangePickerCell>
              </DateRangePickerGridRow>
            </DateRangePickerGridBody>
          </DateRangePickerGrid>
        </DateRangePickerCalendar>
        <p v-if="!applicable" class="dk-range-hint" role="status">
          {{ draft.start && draft.end ? actions.rangeError : actions.rangePartial }}
        </p>
        <div class="dk-date-footer">
          <DkButton size="sm" variant="text" @click="commit(true)">{{ labels.clear }}</DkButton>
          <DkButton size="sm" variant="filled" :disabled="!applicable" @click="commit()">{{ actions.apply }}</DkButton>
        </div>
      </DateRangePickerContent>
    </DateRangePickerRoot>
  </div>
</template>

<style scoped>
.dk-range-trigger {
  display: inline-flex; align-items: center; gap: 8px; min-block-size: var(--dk-control-height); max-inline-size: 100%;
  padding: 4px 12px; border: 0; border-radius: var(--dk-radius-md); font: inherit; font-size: var(--dk-text-body); font-weight: var(--dk-weight-medium);
  font-variant-numeric: tabular-nums; background: var(--dk-surface-field); color: var(--md-sys-color-on-surface); cursor: pointer;
}
.dk-range-trigger:disabled { cursor: default; opacity: .55; }
.dk-range-trigger[data-state='open'] { box-shadow: inset 0 0 0 2px var(--md-sys-color-primary); }
.dk-range-hint { margin: 8px 4px 0; color: var(--md-sys-color-on-surface-variant); font-size: var(--dk-text-xs); }
.dk-range-fields { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-bottom: 8px; }
.dk-range-field { display: grid; gap: 3px; padding: 6px 8px; background: var(--dk-surface-field); border-radius: var(--dk-radius-md); }
.dk-range-calendar .dk-date-day:is([data-selected],[data-highlighted]) {
  border-radius: var(--dk-radius-sm); background: var(--md-sys-color-secondary-container); color: var(--md-sys-color-on-secondary-container);
}
.dk-range-calendar .dk-date-day:is([data-selection-start],[data-selection-end],[data-highlighted-start],[data-highlighted-end]) {
  border-radius: var(--dk-radius-pill); background: var(--md-sys-color-primary); color: var(--md-sys-color-on-primary);
}
</style>
