<script setup lang="ts">
import './calendar.css'
import { overlayPortalTarget } from '../overlays-adapter/portal-target.ts'
import { computed, ref, watch, watchPostEffect } from 'vue'
import { toCalendarDateTime, type DateValue } from '@internationalized/date'
import {
  DatePickerCalendar, DatePickerCell, DatePickerCellTrigger, DatePickerContent, DatePickerField,
  DatePickerGrid, DatePickerGridBody, DatePickerGridHead, DatePickerGridRow, DatePickerHeadCell,
  DatePickerHeading, DatePickerNext, DatePickerPrev, DatePickerRoot, DatePickerTrigger,
  getCalendarLabels, markOverlayFocusRestorationWindow, useLocale,
} from '../overlays-adapter/index.ts'
import { vRipple } from '../motion-ripple/directive.ts'
import DkButton from './DkButton.vue'
import DkIcon from './DkIcon.vue'
import DkDateSegments from './DkDateSegments.vue'
import { formatDateValue, readDateValue, todayValue, type DateFieldType } from './date-field.ts'

const props = defineProps<{
  id: string
  type: DateFieldType
  modelValue?: string | number | null
  name?: string
  label?: string
  ariaLabel?: string
  supportingText?: string
  error?: string
  disabled?: boolean
  readonly?: boolean
  required?: boolean
  min?: string | number
  max?: string | number
  step?: string | number
  variant?: 'filled' | 'outlined'
}>()
const emit = defineEmits<{ 'update:modelValue': [value: string]; enter: [] }>()

const root = ref<HTMLElement>()
const segments = ref<InstanceType<typeof DkDateSegments>>()
const open = ref(false)
const portal = ref<HTMLElement | string>('body')
const locale = useLocale()
const labels = computed(() => getCalendarLabels(locale.value))
const value = computed(() => readDateValue(props.modelValue, props.type))
const minimum = computed(() => readDateValue(props.min, props.type))
const maximum = computed(() => readDateValue(props.max, props.type))
const today = computed(() => open.value ? withDraftTime(todayValue(value.value, props.type)) : undefined)
const todayUnavailable = computed(() => Boolean(today.value && (
  (minimum.value && today.value.compare(minimum.value) < 0) || (maximum.value && today.value.compare(maximum.value) > 0)
)))
const granularity = computed(() => {
  if (props.type === 'date') return 'day'
  return props.step === 'any' || (Number(props.step) > 0 && Number(props.step) % 60 !== 0) ||
    (value.value && 'second' in value.value && (value.value.second || value.value.millisecond)) ? 'second' : 'minute'
})

function setOpen(next: boolean) {
  if (next && (props.disabled || props.readonly)) return
  if (next) {
    portal.value = overlayPortalTarget(root.value)
  } else if (open.value) {
    markOverlayFocusRestorationWindow()
  }
  open.value = next
}

function update(next: DateValue | undefined) {
  if (props.disabled || props.readonly) return
  const formatted = formatDateValue(next && open.value ? withDraftTime(next) : next, props.type)
  if (formatted !== (props.modelValue ?? '')) emit('update:modelValue', formatted)
}

function withDraftTime(date: DateValue) {
  const time = props.type === 'datetime-local' && segments.value?.time()
  return time ? toCalendarDateTime(date).set(time) : date
}

function choose(next: DateValue | undefined) {
  if (!next) segments.value?.clear()
  update(next)
  setOpen(false)
}

function focus() {
  root.value?.querySelector<HTMLElement>('[data-reka-date-field-segment]:not([data-reka-date-field-segment="literal"])')?.focus()
}

watch(() => props.disabled || props.readonly, locked => { if (locked) setOpen(false) })
watchPostEffect(() => {
  const input = root.value?.querySelector<HTMLInputElement>('input')
  if (!input) return
  input.readOnly = Boolean(props.readonly)
  if (props.step != null) input.step = String(props.step)
  else if (granularity.value === 'second') input.step = '1'
  else input.removeAttribute('step')
})

defineExpose({ focus })
</script>

<template>
  <div ref="root" class="dk-date-field" :class="['dk-date-field--' + variant, { 'dk-date-field--invalid': error }]">
    <label v-if="label" :id="id + '-label'" :for="id" class="dk-date-label">{{ label }}</label>
    <DatePickerRoot
      :id="id" :model-value="value ?? null" :open="open" :locale="locale"
      :name="name" :required="required" :readonly="readonly" :disabled="disabled"
      :min-value="minimum" :max-value="maximum" :granularity="granularity"
      prevent-deselect close-on-select
      @update:model-value="update" @update:open="setOpen"
    >
      <DatePickerField
        v-slot="{ segments: parts }" class="dk-date-control"
        :aria-label="ariaLabel" :aria-labelledby="label && !ariaLabel ? id + '-label' : undefined"
        :aria-invalid="error ? true : undefined"
        :aria-describedby="error || supportingText ? id + '-hint' : undefined"
      >
        <DkDateSegments ref="segments" :segments="parts" @enter="emit('enter')" />
        <DatePickerTrigger as-child>
          <button
            v-ripple="!(disabled || readonly)"
            type="button"
            class="dk-date-action dk-press-actuator"
            :disabled="(disabled || readonly) || undefined"
            :aria-label="[labels.open, ariaLabel || label].filter(Boolean).join(' · ')"
          >
            <DkIcon name="calendar-days" :size="18" />
          </button>
        </DatePickerTrigger>
      </DatePickerField>
      <DatePickerContent
        :portal="{ to: portal }" class="dk-date-calendar" align="start" :side-offset="6" :collision-padding="8"
        :aria-label="ariaLabel || label || labels.open" @keydown.esc.stop.prevent="setOpen(false)"
      >
        <DatePickerCalendar v-slot="{ grid, weekDays }">
          <div class="dk-date-header">
            <DatePickerHeading class="dk-date-heading" aria-live="polite" />
            <DatePickerPrev v-ripple class="dk-date-action dk-press-actuator" :aria-label="labels.previous">
              <DkIcon name="chevron-left" :size="18" />
            </DatePickerPrev>
            <DatePickerNext v-ripple class="dk-date-action dk-press-actuator" :aria-label="labels.next">
              <DkIcon name="chevron-right" :size="18" />
            </DatePickerNext>
          </div>
          <DatePickerGrid v-for="month in grid" :key="month.value.toString()" class="dk-date-grid">
            <DatePickerGridHead>
              <DatePickerGridRow>
                <DatePickerHeadCell v-for="(day, index) in weekDays" :key="index">{{ day }}</DatePickerHeadCell>
              </DatePickerGridRow>
            </DatePickerGridHead>
            <DatePickerGridBody>
              <DatePickerGridRow v-for="week in month.rows" :key="week[0]!.toString()">
                <DatePickerCell v-for="day in week" :key="day.toString()" :date="day">
                  <DatePickerCellTrigger
                    v-slot="{ dayValue }" v-ripple :day="day" :month="month.value" class="dk-date-day dk-press-actuator"
                  >
                    {{ dayValue }}
                  </DatePickerCellTrigger>
                </DatePickerCell>
              </DatePickerGridRow>
            </DatePickerGridBody>
          </DatePickerGrid>
        </DatePickerCalendar>
        <div class="dk-date-footer">
          <DkButton variant="text" size="sm" @click="choose(undefined)">{{ labels.clear }}</DkButton>
          <DkButton variant="text" size="sm" :disabled="todayUnavailable" @click="choose(today)">{{ labels.today }}</DkButton>
        </div>
      </DatePickerContent>
    </DatePickerRoot>
    <p v-if="error || supportingText" :id="id + '-hint'" class="dk-date-hint">{{ error || supportingText }}</p>
  </div>
</template>
