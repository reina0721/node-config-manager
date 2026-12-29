<script setup lang="ts">
withDefaults(
  defineProps<{
    size?: number
    label?: string
  }>(),
  {
    size: 15,
    label: undefined,
  },
)
</script>

<template>
  <svg
    class="dk-spinner"
    :width="size"
    :height="size"
    viewBox="0 0 24 24"
    fill="none"
    :role="label ? 'status' : undefined"
    :aria-label="label"
    :aria-hidden="label ? undefined : 'true'"
  >
    <circle
      class="dk-spinner__track"
      cx="12"
      cy="12"
      r="9"
      stroke="currentColor"
      stroke-width="2.4"
    />
    <path
      class="dk-spinner__arc"
      d="M21 12a9 9 0 0 0-9-9"
      stroke="currentColor"
      stroke-width="2.4"
      stroke-linecap="round"
    />
  </svg>
</template>

<style scoped>
.dk-spinner {
  display: inline-block;
  flex-shrink: 0;
  vertical-align: middle;
  animation: dk-spinner-rotate 0.78s linear infinite;
}

.dk-spinner__track {
  opacity: 0.22;
}

:root[data-reduced-motion='true'] .dk-spinner {
  animation: none;
}

@media (prefers-reduced-motion: reduce) {
  .dk-spinner {
    animation: none;
  }
}

@keyframes dk-spinner-rotate {
  to {
    transform: rotate(360deg);
  }
}
</style>
