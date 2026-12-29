<script setup lang="ts">
import {
  DatePickerInput, injectDateFieldRootContext, type DatePickerInputProps,
} from '../overlays-adapter/index.ts'

defineProps<{ segments: { part: DatePickerInputProps['part']; value: string }[] }>()
defineEmits<{ enter: [] }>()

const field = injectDateFieldRootContext()

// Reka retains partially entered segments while its complete DateValue is empty.
function time() {
  const draft = field.segmentValues.value
  if (!('hour' in draft)) return undefined
  return { hour: draft.hour ?? 0, minute: draft.minute ?? 0, second: draft.second ?? 0 }
}

function clear() {
  const draft = field.segmentValues.value
  draft.year = draft.month = draft.day = null
  if ('hour' in draft) {
    draft.hour = draft.minute = null
    if ('second' in draft) draft.second = null
    draft.dayPeriod = 'AM'
  }
}

defineExpose({ time, clear })
</script>

<template>
  <span class="dk-date-segments" @keydown.enter="$emit('enter')">
    <DatePickerInput
      v-for="(segment, index) in segments"
      :key="segment.part === 'literal' ? 'literal-' + index : segment.part" :part="segment.part"
    >
      {{ segment.value }}
    </DatePickerInput>
  </span>
</template>
