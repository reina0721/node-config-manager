<script setup lang="ts">
defineProps<{
  open: boolean
}>()
</script>

<template>
  <Transition name="dk-collapse">
    <div v-if="open" class="dk-collapse">
      <div class="dk-collapse__clip">
        <slot />
      </div>
    </div>
  </Transition>
</template>

<style scoped>
.dk-collapse {
  display: grid;
  grid-template-rows: 1fr;
  min-inline-size: 0;
}

.dk-collapse__clip {
  min-block-size: 0;
  min-inline-size: 0;
  overflow: hidden;
}

.dk-collapse-enter-active {
  transition:
    grid-template-rows var(--dk-duration-fast, 150ms) var(--dk-ease-out-smooth),
    opacity var(--dk-duration-fast, 150ms) var(--dk-ease-out-smooth);
}

.dk-collapse-leave-active {
  transition:
    grid-template-rows var(--dk-duration-micro, 110ms) var(--dk-ease-exit),
    opacity var(--dk-duration-micro, 110ms) var(--dk-ease-exit);
}

.dk-collapse-enter-from,
.dk-collapse-leave-to {
  grid-template-rows: 0fr;
  opacity: 0;
}
</style>
