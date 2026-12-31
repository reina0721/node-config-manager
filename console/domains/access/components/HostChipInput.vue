<script setup lang="ts">
import { DkField, DkIconButton } from '~/ui'
import { computed, ref } from 'vue'

const props = withDefaults(
  defineProps<{
    modelValue: string[]
    mode?: 'address' | 'tag'
    label?: string
    placeholder?: string
    supportingText?: string
    error?: string
    invalidEntryError?: string
    removeLabel?: string
    required?: boolean
    disabled?: boolean
  }>(),
  {
    mode: 'tag',
    required: false,
    disabled: false,
  },
)

const emit = defineEmits<{
  'update:modelValue': [value: string[]]
}>()

const fieldRef = ref<InstanceType<typeof DkField> | null>(null)
const draft = ref('')
const localError = ref<string | null>(null)

let composing = false
let compositionEndedAt = -Infinity

const effectiveError = computed(() => localError.value || props.error || '')

function isValidPort(portStr: string): boolean {
  if (!/^\d{1,5}$/.test(portStr)) return false
  const n = Number(portStr)
  return Number.isInteger(n) && n >= 1 && n <= 65535
}

function isValidIpv4(host: string): boolean {
  const parts = host.split('.')
  if (parts.length !== 4) return false
  const nums: number[] = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false
    if (part.length > 1 && part.startsWith('0')) return false
    const n = Number(part)
    if (n < 0 || n > 255) return false
    nums.push(n)
  }
  const [a, b, c, d] = nums as [number, number, number, number]
  // Reject 0.0.0.0, 255.255.255.255, and multicast 224.0.0.0/4
  if (a === 0 && b === 0 && c === 0 && d === 0) return false
  if (a === 255 && b === 255 && c === 255 && d === 255) return false
  if (a >= 224 && a <= 239) return false
  return true
}

function expandIpv6Groups(segment: string): string[] | null {
  if (!segment) return []
  const items = segment.split(':')
  const groups: string[] = []
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i]!
    if (item.includes('.')) {
      if (i !== items.length - 1 || !isValidIpv4(item)) return null
      groups.push('0', '0')
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(item)) return null
      groups.push(item)
    }
  }
  return groups
}

function isValidIpv6(ip: string): boolean {
  if (!ip || ip.length > 45 || !ip.includes(':')) return false
  if (/[^0-9a-fA-F:.]/.test(ip)) return false
  const doubleColonParts = ip.split('::')
  if (doubleColonParts.length > 2) return false

  const allGroups: string[] = []
  if (doubleColonParts.length === 2) {
    const left = expandIpv6Groups(doubleColonParts[0]!)
    const right = expandIpv6Groups(doubleColonParts[1]!)
    if (!left || !right) return false
    const totalGroups = left.length + right.length
    if (totalGroups >= 8) return false
    allGroups.push(...left, ...Array.from({ length: 8 - totalGroups }, () => '0'), ...right)
  } else {
    const groups = expandIpv6Groups(ip)
    if (!groups || groups.length !== 8) return false
    allGroups.push(...groups)
  }

  // Reject unspecified :: and multicast ff00::/8
  const allZero = allGroups.every(g => Number.parseInt(g, 16) === 0)
  if (allZero) return false
  const firstHextet = Number.parseInt(allGroups[0]!, 16)
  if ((firstHextet & 0xff00) === 0xff00) return false
  return true
}

function isValidDomain(host: string): boolean {
  if (!host || host.length > 253) return false
  if (host.startsWith('.') || host.endsWith('.')) return false
  const labels = host.split('.')
  if (labels.length < 2) return false
  if (/^\d+$/.test(labels[labels.length - 1]!)) return false
  for (const label of labels) {
    if (!label || label.length > 63) return false
    if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(label)) return false
  }
  return true
}

function isValidAddressEntry(raw: string): boolean {
  if (!raw || raw.length > 265) return false
  if (/[\s\p{Cc}]/u.test(raw)) return false

  if (raw.startsWith('[')) {
    const closeIdx = raw.indexOf(']')
    if (closeIdx <= 1) return false
    const ipStr = raw.slice(1, closeIdx)
    const after = raw.slice(closeIdx + 1)
    if (!isValidIpv6(ipStr)) return false
    if (!after) return true
    if (!after.startsWith(':')) return false
    return isValidPort(after.slice(1))
  }

  const firstColon = raw.indexOf(':')
  const lastColon = raw.lastIndexOf(':')
  if (firstColon !== -1 && firstColon !== lastColon) {
    return isValidIpv6(raw)
  }

  if (firstColon !== -1) {
    const host = raw.slice(0, firstColon)
    const portStr = raw.slice(firstColon + 1)
    if (!isValidPort(portStr)) return false
    return isValidIpv4(host) || isValidDomain(host)
  }

  return isValidIpv4(raw) || isValidDomain(raw)
}

function isValidTagEntry(raw: string): boolean {
  if (!raw || raw.length > 64) return false
  if (/[\s\p{Cc}]/u.test(raw)) return false
  return true
}

function normalizeToken(raw: string): string {
  const trimmed = raw.trim()
  return props.mode === 'tag' ? trimmed.toLowerCase() : trimmed
}

function validateToken(token: string): boolean {
  return props.mode === 'address' ? isValidAddressEntry(token) : isValidTagEntry(token)
}

function commitRawText(raw: string): boolean {
  const tokens = raw
    .split(/[\r\n,;\s]+/)
    .map(normalizeToken)
    .filter(Boolean)

  if (tokens.length === 0) {
    draft.value = ''
    localError.value = null
    return true
  }

  const next = [...props.modelValue]
  const seen = new Set(next.map(item => item.toLowerCase()))
  const invalidTokens: string[] = []

  for (const token of tokens) {
    if (!validateToken(token)) {
      invalidTokens.push(token)
      continue
    }
    const key = token.toLowerCase()
    if (!seen.has(key)) {
      seen.add(key)
      next.push(token)
    }
  }

  if (next.length !== props.modelValue.length) {
    emit('update:modelValue', next)
  }

  if (invalidTokens.length > 0) {
    draft.value = invalidTokens.join(' ')
    localError.value = props.invalidEntryError || 'Invalid entry'
    return false
  }

  draft.value = ''
  localError.value = null
  return true
}

function removeAt(index: number) {
  if (props.disabled) return
  const next = props.modelValue.filter((_, i) => i !== index)
  emit('update:modelValue', next)
  void fieldRef.value?.focus()
}

function onCompositionStart() {
  composing = true
}

function onCompositionEnd() {
  composing = false
  compositionEndedAt = performance.now()
}

function onDraftUpdate(val: string) {
  draft.value = val
  if (localError.value) {
    localError.value = null
  }
}

function onEnter() {
  if (props.disabled) return
  if (draft.value.trim().length > 0) {
    commitRawText(draft.value)
  }
}

function onKeyDown(ev: KeyboardEvent) {
  if (props.disabled) return
  if (ev.isComposing || ev.keyCode === 229) return
  if (composing || performance.now() - compositionEndedAt < 24) return

  if (ev.key === ',' || ev.key === ';' || ev.key === ' ') {
    if (draft.value.trim().length > 0) {
      ev.preventDefault()
      commitRawText(draft.value)
    } else {
      ev.preventDefault()
    }
    return
  }

  if (ev.key === 'Backspace' && draft.value === '' && props.modelValue.length > 0) {
    ev.preventDefault()
    removeAt(props.modelValue.length - 1)
  }
}

function onPaste(ev: ClipboardEvent) {
  if (props.disabled) return
  const text = ev.clipboardData?.getData('text/plain')
  if (!text) return
  if (/[\r\n,;\s]/.test(text.trim()) || props.mode === 'address') {
    ev.preventDefault()
    const combined = draft.value ? `${draft.value} ${text}` : text
    commitRawText(combined)
  }
}

function onFocusOut() {
  if (draft.value.trim().length > 0) {
    commitRawText(draft.value)
  }
}

function commitPending(): boolean {
  if (draft.value.trim().length === 0) {
    localError.value = null
    return true
  }
  return commitRawText(draft.value)
}

function focus() {
  void fieldRef.value?.focus()
}

function reset() {
  draft.value = ''
  localError.value = null
}

defineExpose({ commitPending, focus, reset })
</script>

<template>
  <div class="nc-chip-field" :class="{ 'nc-chip-field--mono': mode === 'address' }">
    <div
      class="nc-chip-field__input-wrap"
      @compositionstart="onCompositionStart"
      @compositionend="onCompositionEnd"
      @keydown="onKeyDown"
      @paste="onPaste"
      @focusout="onFocusOut"
    >
      <DkField
        ref="fieldRef"
        :model-value="draft"
        :label="label"
        :placeholder="placeholder"
        :supporting-text="supportingText"
        :error="effectiveError"
        :required="required && modelValue.length === 0"
        :disabled="disabled"
        autocomplete="off"
        @update:model-value="onDraftUpdate"
        @enter="onEnter"
      />
    </div>

    <div v-if="modelValue.length > 0" class="nc-chip-field__chips" role="list">
      <span
        v-for="(item, idx) in modelValue"
        :key="`${item}-${idx}`"
        role="listitem"
        class="nc-chip"
        :class="{ 'nc-chip--mono': mode === 'address' }"
      >
        <span class="nc-chip__text" :title="item">{{ item }}</span>
        <DkIconButton
          v-if="!disabled"
          size="sm"
          icon="x"
          class="nc-chip__remove"
          :label="removeLabel ? removeLabel.replace('{item}', item) : `Remove ${item}`"
          @click.stop="removeAt(idx)"
        />
      </span>
    </div>
  </div>
</template>

<style scoped>
.nc-chip-field {
  display: flex;
  flex-direction: column;
  width: 100%;
  min-width: 0;
  gap: 8px;
}

.nc-chip-field__input-wrap {
  width: 100%;
  min-width: 0;
}

.nc-chip-field--mono :deep(.dk-field__control) {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
}

.nc-chip-field__chips {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.nc-chip {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  max-width: 100%;
  min-block-size: 26px;
  padding: 2px 4px 2px 10px;
  border-radius: var(--dk-radius-pill);
  background: var(--md-sys-color-secondary-container);
  color: var(--md-sys-color-on-secondary-container);
  font-size: var(--dk-text-xs);
  line-height: 1.3;
  user-select: none;
}

.nc-chip--mono {
  font-family: var(--dk-font-mono);
}

.nc-chip__text {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  min-width: 0;
}

.nc-chip__remove {
  --dk-icon-btn-size: 20px;
  flex-shrink: 0;
}
</style>
