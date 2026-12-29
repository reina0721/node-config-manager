<script setup lang="ts">
import { computed } from 'vue'
import { useControlLabels } from '../overlays-adapter/control-labels.ts'
import { ProgressIndicator, ProgressRoot } from '../overlays-adapter/index.ts'
import DkBadge from './DkBadge.vue'
import DkButton from './DkButton.vue'
import DkIcon from './DkIcon.vue'
import DkIconButton from './DkIconButton.vue'

export interface DkBatchTaskSummary {
  id: string
  label: string
  total: number
  succeeded: number
  failed: number
  status: 'running' | 'paused' | 'completed' | 'cancelled'
  retryAfterSeconds?: number
}

const props = defineProps<{
  task: DkBatchTaskSummary | null
  dismissLabel?: string
}>()

const emit = defineEmits<{
  pause: [taskId: string]
  resume: [taskId: string]
  cancel: [taskId: string]
  'retry-failed': [taskId: string]
  dismiss: [taskId: string]
}>()

const labels = useControlLabels()

const doneCount = computed(() =>
  props.task ? props.task.succeeded + props.task.failed : 0,
)

const percent = computed(() => {
  if (!props.task || props.task.total <= 0) return 0
  return Math.min(100, Math.round((doneCount.value / props.task.total) * 100))
})
</script>

<template>
  <Transition name="dk-batch-bar">
    <aside v-if="task" class="dk-batch-bar" role="region" aria-live="polite">
      <div class="dk-batch-bar__left">
        <DkIcon
          :name="task.status === 'running' ? 'refresh' : task.status === 'paused' ? 'pause' : 'check-circle'"
          :size="17"
          :class="{ 'dk-batch-bar__spin': task.status === 'running' }"
        />
        <div class="dk-batch-bar__meta">
          <div class="dk-batch-bar__title">
            <span>{{ task.label }}</span>
            <span class="dk-tabular dk-batch-bar__count">
              {{ doneCount }} / {{ task.total }} ({{ percent }}%)
            </span>
          </div>
          <ProgressRoot :model-value="percent" :max="100" class="dk-batch-bar__progress" :aria-label="task.label">
            <ProgressIndicator
              class="dk-batch-bar__progress-fill"
              :style="{ transform: `translateX(-${100 - percent}%)` }"
            />
          </ProgressRoot>
        </div>
      </div>

      <div class="dk-batch-bar__actions">
        <DkBadge v-if="task.failed > 0" tone="danger">
          {{ labels.batchFailedCount(task.failed) }}
        </DkBadge>
        <DkBadge v-if="task.retryAfterSeconds && task.retryAfterSeconds > 0" tone="warning">
          {{ labels.batchBackoffSeconds(task.retryAfterSeconds) }}
        </DkBadge>

        <DkButton
          v-if="task.status === 'running'"
          variant="tonal"
          size="sm"
          icon="pause"
          @click="emit('pause', task.id)"
        >
          {{ labels.batchPause }}
        </DkButton>
        <DkButton
          v-if="task.status === 'paused'"
          variant="filled"
          size="sm"
          icon="play"
          @click="emit('resume', task.id)"
        >
          {{ labels.batchResume }}
        </DkButton>
        <DkButton
          v-if="task.status === 'running' || task.status === 'paused'"
          variant="text"
          size="sm"
          @click="emit('cancel', task.id)"
        >
          {{ labels.batchCancel }}
        </DkButton>
        <DkButton
          v-if="(task.status === 'completed' || task.status === 'cancelled') && task.failed > 0"
          variant="tonal"
          size="sm"
          icon="rotate-ccw"
          @click="emit('retry-failed', task.id)"
        >
          {{ labels.batchRetryFailed }}
        </DkButton>
        <DkIconButton
          v-if="task.status === 'completed' || task.status === 'cancelled'"
          icon="x"
          :label="dismissLabel ?? labels.close"
          @click="emit('dismiss', task.id)"
        />
      </div>
    </aside>
  </Transition>
</template>

<style scoped>
.dk-batch-bar {
  position: fixed;
  left: 50%;
  bottom: 18px;
  z-index: var(--dk-z-batch-bar, 840);
  transform: translateX(-50%);
  width: min(760px, calc(100vw - 32px));
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 12px 16px;
  border-radius: var(--dk-radius-xl);
  background: var(--dk-surface-overlay);
  color: var(--md-sys-color-on-surface);
  box-shadow: var(--dk-shadow-overlay);
}

.dk-batch-bar__left {
  display: flex;
  align-items: center;
  gap: 12px;
  flex: 1 1 240px;
  min-width: 0;
}

.dk-batch-bar__meta {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.dk-batch-bar__title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-semibold);
}

.dk-batch-bar__count {
  font-size: var(--dk-text-xs);
  color: var(--md-sys-color-on-surface-variant);
}

.dk-batch-bar__progress {
  position: relative;
  overflow: hidden;
  width: 100%;
  height: 5px;
  border-radius: var(--dk-radius-pill);
  background: var(--dk-surface-inset);
}

.dk-batch-bar__progress-fill {
  width: 100%;
  height: 100%;
  border-radius: inherit;
  background: var(--md-sys-color-primary);
  transition: transform 180ms var(--dk-ease-out-smooth);
}

.dk-batch-bar__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.dk-batch-bar__spin {
  color: var(--md-sys-color-primary);
  animation: dk-batch-spin 1s linear infinite;
}

@keyframes dk-batch-spin {
  to { transform: rotate(360deg); }
}

.dk-batch-bar-enter-active {
  transition:
    opacity var(--dk-duration-base, 185ms) var(--dk-ease-out-smooth),
    transform var(--dk-duration-base, 185ms) var(--dk-ease-out-smooth);
}

.dk-batch-bar-leave-active {
  transition:
    opacity var(--dk-duration-exit, 90ms) var(--dk-ease-exit),
    transform var(--dk-duration-exit, 90ms) var(--dk-ease-exit);
}

.dk-batch-bar-enter-from,
.dk-batch-bar-leave-to {
  opacity: 0;
  transform: translate(-50%, 16px);
}
</style>
