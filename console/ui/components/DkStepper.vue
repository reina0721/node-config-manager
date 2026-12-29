<script setup lang="ts">
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import DkButton from './DkButton.vue'

export interface DkStepItem {
  readonly key: string
  readonly label: string
  readonly icon?: string
}

withDefaults(
  defineProps<{
    steps: readonly DkStepItem[]
    currentStep: number
    maxVisitedStep?: number
    label?: string
  }>(),
  {
    maxVisitedStep: undefined,
    label: undefined,
  },
)

const labels = useControlLabels()

const emit = defineEmits<{
  'update:currentStep': [stepIndex: number]
}>()
</script>

<template>
  <nav class="dk-stepper" :aria-label="label ?? labels.steps">
    <DkButton
      v-for="(step, idx) in steps"
      :key="step.key"
      :variant="idx === currentStep ? 'filled' : 'tonal'"
      :icon="idx < currentStep ? 'check-circle' : step.icon"
      :aria-current="idx === currentStep ? 'step' : undefined"
      :disabled="maxVisitedStep !== undefined && idx > maxVisitedStep"
      class="dk-stepper__btn"
      @click="emit('update:currentStep', idx)"
    >
      <span class="dk-stepper__num dk-tabular">{{ idx + 1 }}.</span>
      <span>{{ step.label }}</span>
    </DkButton>
  </nav>
</template>

<style scoped>
.dk-stepper {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 8px;
  min-inline-size: 0;
}

.dk-stepper__num {
  opacity: 0.78;
}
</style>
