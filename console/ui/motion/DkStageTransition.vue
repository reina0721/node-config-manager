<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useUiPreferences } from '../components/preference-context.ts'
import { isReducedMotionActive } from '../motion-ripple/directive.ts'

const props = withDefaults(
  defineProps<{
    stageKey: string | number
    order?: readonly (string | number)[]
    tag?: string
    layout?: 'stack' | 'block'
    appear?: boolean
  }>(),
  {
    tag: 'div',
    layout: 'stack',
    appear: false,
  },
)

const direction = ref<'initial' | 'forward' | 'backward' | 'neutral'>(
  props.appear ? 'neutral' : 'initial',
)
const lockedMinHeight = ref(0)

watch(
  () => props.stageKey,
  (next, prev) => {
    if (next === prev) return
    if (props.order && props.order.length > 1) {
      const prevIdx = props.order.indexOf(prev)
      const nextIdx = props.order.indexOf(next)
      if (prevIdx !== -1 && nextIdx !== -1 && prevIdx !== nextIdx) {
        direction.value = nextIdx > prevIdx ? 'forward' : 'backward'
        return
      }
    }
    direction.value = 'neutral'
  },
  { flush: 'sync' },
)

const prefs = useUiPreferences()
const quiet = computed(
  () =>
    prefs.reducedMotion.value
    || prefs.pageTransitionStyle.value === 'none'
    || isReducedMotionActive(),
)

const transitionName = computed(() => (quiet.value ? '' : 'dk-stage'))

function onBeforeLeave(el: Element) {
  if (quiet.value) return
  if (el instanceof HTMLElement && el.offsetHeight > 0) {
    lockedMinHeight.value = el.offsetHeight
  }
}

function clearHeightLock() {
  lockedMinHeight.value = 0
}
</script>

<template>
  <component
    :is="tag"
    class="dk-stage"
    :class="`dk-stage--${layout}`"
    :data-dk-stage-dir="direction"
    :style="lockedMinHeight > 0 ? { minBlockSize: `${lockedMinHeight}px` } : undefined"
  >
    <Transition
      :name="transitionName"
      :appear="appear && !quiet"
      :css="!quiet"
      type="transition"
      mode="out-in"
      @before-leave="onBeforeLeave"
      @after-enter="clearHeightLock"
      @enter-cancelled="clearHeightLock"
      @leave-cancelled="clearHeightLock"
    >
      <div :key="stageKey" class="dk-stage__frame" :class="`dk-stage__frame--${layout}`">
        <slot />
      </div>
    </Transition>
  </component>
</template>

<style scoped>
.dk-stage {
  min-inline-size: 0;
}

.dk-stage--stack,
.dk-stage__frame--stack {
  display: flex;
  flex-direction: column;
  flex: 1 0 auto;
  min-inline-size: 0;
  gap: var(--dk-stage-gap, var(--dk-layout-gap, 18px));
}

.dk-stage__frame--block {
  min-inline-size: 0;
}
</style>
