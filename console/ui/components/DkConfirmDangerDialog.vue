<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import DkButton from './DkButton.vue'
import DkDialog from './DkDialog.vue'
import DkField from './DkField.vue'
import DkIcon from './DkIcon.vue'

const props = withDefaults(
  defineProps<{
    open: boolean
    title: string
    description?: string
    impactSummary?: string
    confirmKeyword?: string
    requireReason?: boolean
    maxReasonRunes?: number
    confirmLabel?: string
    cancelLabel?: string
    reasonLabel?: string
    reasonPlaceholder?: string
    keywordLabel?: string
    loading?: boolean
  }>(),
  {
    requireReason: true,
    maxReasonRunes: 256,
    confirmLabel: 'Confirm',
    cancelLabel: 'Cancel',
    reasonLabel: 'Audit Reason',
    reasonPlaceholder: 'Enter governance reason...',
    keywordLabel: 'Type confirmation keyword',
    loading: false,
  },
)

const emit = defineEmits<{
  'update:open': [value: boolean]
  confirm: [payload: { reason: string }]
}>()

const reason = ref('')
const typedKeyword = ref('')

watch(
  () => props.open,
  opened => {
    if (opened) {
      reason.value = ''
      typedKeyword.value = ''
    }
  },
)

// UTF-8 rune count matching Go backend utf8.RuneCountInString
const runeCount = computed(() => Array.from(reason.value.trim()).length)

const canConfirm = computed(() => {
  if (props.loading) return false
  if (props.requireReason && runeCount.value === 0) return false
  if (runeCount.value > props.maxReasonRunes) return false
  if (props.confirmKeyword && typedKeyword.value.trim() !== props.confirmKeyword) return false
  return true
})

function submit() {
  if (!canConfirm.value) return
  emit('confirm', { reason: reason.value.trim() })
}
</script>

<template>
  <DkDialog
    :open="open"
    :title="title"
    :description="description"
    size="md"
    tier="confirm"
    alert
    :dismissible="!loading"
    @update:open="v => emit('update:open', v)"
  >
    <div class="dk-danger-body">
      <div v-if="impactSummary" class="dk-danger-callout">
        <DkIcon name="alert-triangle" :size="18" class="dk-danger-callout__icon" />
        <p class="dk-danger-callout__text">{{ impactSummary }}</p>
      </div>

      <slot />

      <DkField
        v-if="requireReason"
        v-model="reason"
        type="textarea"
        :rows="3"
        :label="reasonLabel"
        :placeholder="reasonPlaceholder"
        :required="true"
        :supporting-text="`${runeCount} / ${maxReasonRunes}`"
        :error="runeCount > maxReasonRunes ? `${runeCount} / ${maxReasonRunes}` : undefined"
      />

      <DkField
        v-if="confirmKeyword"
        v-model="typedKeyword"
        :label="`${keywordLabel} (${confirmKeyword})`"
        :placeholder="confirmKeyword"
        :required="true"
        @enter="submit"
      />
    </div>

    <template #footer>
      <DkButton variant="text" :disabled="loading" @click="emit('update:open', false)">
        {{ cancelLabel }}
      </DkButton>
      <DkButton variant="danger" :disabled="!canConfirm" :loading="loading" @click="submit">
        {{ confirmLabel }}
      </DkButton>
    </template>
  </DkDialog>
</template>

<style scoped>
.dk-danger-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.dk-danger-callout {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border-radius: var(--dk-radius-md);
  background: var(--md-sys-color-error-container);
  color: var(--md-sys-color-on-error-container);
}

.dk-danger-callout__icon {
  margin-top: 1px;
  flex-shrink: 0;
}

.dk-danger-callout__text {
  margin: 0;
  font-size: var(--dk-text-body);
  line-height: var(--dk-leading-normal);
}
</style>
