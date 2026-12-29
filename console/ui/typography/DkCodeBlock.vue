<script setup lang="ts">
import { ref } from 'vue'
import DkIconButton from '../components/DkIconButton.vue'

const props = withDefaults(
  defineProps<{
    code?: string
    maxHeight?: string
    wrap?: boolean
    copyLabel?: string
  }>(),
  {
    code: undefined,
    maxHeight: '280px',
    wrap: true,
    copyLabel: undefined,
  },
)

const copied = ref(false)
let copyTimer: ReturnType<typeof setTimeout> | undefined

async function copyCode() {
  if (!props.code) return
  try {
    await navigator.clipboard?.writeText(props.code)
    copied.value = true
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      copied.value = false
    }, 1400)
  } catch {
    // Ignore restricted clipboard environments
  }
}
</script>

<template>
  <div class="dk-code-block" :style="{ '--dk-code-max-h': maxHeight }">
    <div v-if="copyLabel && code" class="dk-code-block__toolbar">
      <DkIconButton
        :icon="copied ? 'check' : 'copy'"
        :label="copyLabel"
        @click="copyCode"
      />
    </div>
    <pre
      class="dk-code-block__pre"
      :class="{ 'dk-code-block__pre--wrap': wrap, 'dk-code-block__pre--with-copy': Boolean(copyLabel && code) }"
    ><code><slot>{{ code }}</slot></code></pre>
  </div>
</template>

<style scoped>
.dk-code-block {
  position: relative;
  min-inline-size: 0;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-inset);
  color: var(--md-sys-color-on-surface);
  overflow: hidden;
}

.dk-code-block__toolbar {
  position: absolute;
  top: 6px;
  inset-inline-end: 6px;
  z-index: 1;
}

.dk-code-block__pre {
  margin: 0;
  padding: 12px 14px;
  max-block-size: var(--dk-code-max-h, 280px);
  overflow: auto;
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-relaxed);
  white-space: pre;
  tab-size: 2;
}

.dk-code-block__pre--wrap {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}

.dk-code-block__pre--with-copy {
  padding-inline-end: 44px;
}

@media (forced-colors: active) {
  .dk-code-block {
    border: 1px solid CanvasText;
  }
}
</style>
