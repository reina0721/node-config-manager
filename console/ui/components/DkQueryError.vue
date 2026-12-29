<script setup lang="ts">
import { computed } from 'vue'
import DkCopyable from '../typography/DkCopyable.vue'
import DkBadge from './DkBadge.vue'
import DkEmptyState from './DkEmptyState.vue'
import { useTableLabels } from './table-labels.ts'

const props = defineProps<{
  error?: unknown
}>()

defineEmits<{
  retry: []
}>()

const labels = useTableLabels()

const GENERIC_TRANSPORT_MESSAGES = new Set([
  'request failed',
  'network or transport error',
  'failed to fetch',
  'load failed',
  'networkerror when attempting to fetch resource.',
])

const parsed = computed(() => {
  const err = props.error
  if (err === null || err === undefined) {
    return {
      hasError: false,
      status: undefined as number | undefined,
      code: undefined as string | undefined,
      requestId: undefined as string | undefined,
      rawMessage: undefined as string | undefined,
      errorName: undefined as string | undefined,
    }
  }
  if (typeof err === 'string') {
    return {
      hasError: true,
      status: undefined,
      code: undefined,
      requestId: undefined,
      rawMessage: err.trim() || undefined,
      errorName: undefined,
    }
  }
  if (typeof err === 'object') {
    const rec = err as Record<string, unknown>
    const rawStatus = typeof rec.status === 'number'
      ? rec.status
      : typeof rec.statusCode === 'number'
        ? rec.statusCode
        : undefined
    const status = typeof rawStatus === 'number' && Number.isFinite(rawStatus) && rawStatus >= 0
      ? rawStatus
      : undefined
    const code = typeof rec.code === 'string' && rec.code.trim() ? rec.code.trim() : undefined
    const requestId = typeof rec.requestId === 'string' && rec.requestId.trim() ? rec.requestId.trim() : undefined
    const rawMessage = typeof rec.message === 'string' && rec.message.trim() ? rec.message.trim() : undefined
    const errorName = typeof rec.name === 'string' && rec.name.trim() ? rec.name.trim() : undefined
    return {
      hasError: true,
      status,
      code,
      requestId,
      rawMessage,
      errorName,
    }
  }
  return {
    hasError: true,
    status: undefined,
    code: undefined,
    requestId: undefined,
    rawMessage: String(err).trim() || undefined,
    errorName: undefined,
  }
})

const resolvedCopy = computed(() => {
  const l = labels.value
  const { hasError, status, code, rawMessage, errorName } = parsed.value
  if (!hasError) {
    return { title: l.error, hint: l.errorHint }
  }

  let title = l.error
  let defaultHint = l.errorHint

  if (code === 'auth.bearer_required' || (status === 401 && code?.startsWith('high'))) {
    title = l.errorHighSec
    defaultHint = l.errorHighSecHint
  } else if (status === 401) {
    title = l.errorAuth
    defaultHint = l.errorAuthHint
  } else if (status === 403) {
    title = l.errorForbidden
    defaultHint = l.errorForbiddenHint
  } else if (status === 404) {
    title = l.errorNotFound
    defaultHint = l.errorNotFoundHint
  } else if (status === 429) {
    title = l.errorRateLimited
    defaultHint = l.errorRateLimitedHint
  } else if (status === 0 || code === 'network.unreachable') {
    title = l.errorNetwork
    defaultHint = l.errorNetworkHint
  } else if (typeof status === 'number' && status >= 500) {
    title = l.errorServer
    defaultHint = l.errorServerHint
  }

  const isRawJsException = Boolean(
    (errorName && ['TypeError', 'ReferenceError', 'SyntaxError', 'RangeError', 'URIError'].includes(errorName))
    || (rawMessage && /^(?:TypeError|ReferenceError|SyntaxError|RangeError|URIError):|Cannot read propert(?:y|ies) of (?:undefined|null)/i.test(rawMessage)),
  )
  const isGenericTransport = rawMessage
    ? GENERIC_TRANSPORT_MESSAGES.has(rawMessage.toLowerCase())
    : false

  const hint = rawMessage && !isRawJsException && !isGenericTransport
    ? rawMessage
    : defaultHint

  return { title, hint }
})

const showStatusBadge = computed(() => typeof parsed.value.status === 'number' && parsed.value.status > 0)
const showCodeBadge = computed(() => {
  const code = parsed.value.code
  if (!code) return false
  if (showStatusBadge.value && code === `http.status_${parsed.value.status}`) return false
  return true
})
const hasDiagnostics = computed(
  () => showStatusBadge.value || showCodeBadge.value || Boolean(parsed.value.requestId),
)
</script>

<template>
  <div role="alert" class="dk-query-error">
    <DkEmptyState
      icon="alert-triangle"
      :title="resolvedCopy.title"
      :description="resolvedCopy.hint"
      :action-label="labels.retry"
      @action="$emit('retry')"
    >
      <div v-if="hasDiagnostics" class="dk-query-error__meta">
        <div v-if="showStatusBadge || showCodeBadge" class="dk-query-error__badges">
          <DkBadge v-if="showStatusBadge" tone="danger" size="sm" class="dk-tabular">
            HTTP {{ parsed.status }}
          </DkBadge>
          <DkBadge v-if="showCodeBadge" tone="neutral" size="sm">
            {{ parsed.code }}
          </DkBadge>
        </div>
        <DkCopyable
          v-if="parsed.requestId"
          :value="parsed.requestId"
          :display-text="`${labels.requestId}: ${parsed.requestId}`"
          size="xs"
        />
      </div>
    </DkEmptyState>
  </div>
</template>

<style scoped>
.dk-query-error__meta {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  margin-bottom: 4px;
}

.dk-query-error__badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: center;
  gap: 6px;
}
</style>
