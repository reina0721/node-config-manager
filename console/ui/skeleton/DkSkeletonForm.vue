<script setup lang="ts">
import DkSkeletonBone from './DkSkeletonBone.vue'
import DkSkeletonControl from './DkSkeletonControl.vue'

withDefaults(
  defineProps<{
    fields?: number
    columns?: 1 | 2
    showActions?: boolean
    card?: boolean
  }>(),
  {
    fields: 4,
    columns: 1,
    showActions: true,
    card: true,
  },
)
</script>

<template>
  <div class="dk-skeleton-form" :class="{ 'dk-skeleton-form--card': card }" aria-hidden="true">
    <div class="dk-skeleton-form__head">
      <DkSkeletonBone shape="line" width="36%" height="18px" />
      <DkSkeletonBone shape="line" width="62%" height="12px" />
    </div>

    <div class="dk-skeleton-form__grid" :class="`dk-skeleton-form__grid--cols-${columns}`">
      <div v-for="idx in fields" :key="idx" class="dk-skeleton-form__field">
        <DkSkeletonBone shape="line" :width="idx % 2 === 0 ? '28%' : '38%'" height="11px" />
        <DkSkeletonControl kind="input" />
      </div>
    </div>

    <div v-if="showActions" class="dk-skeleton-form__actions">
      <DkSkeletonControl kind="button-sm" width="84px" />
      <DkSkeletonControl kind="button-sm" width="108px" />
    </div>
  </div>
</template>

<style scoped>
.dk-skeleton-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
  min-inline-size: 0;
}

.dk-skeleton-form--card {
  padding: var(--dk-card-pad-lg, 20px 22px);
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
}

.dk-skeleton-form__head {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.dk-skeleton-form__grid {
  display: grid;
  gap: 14px;
  min-inline-size: 0;
}

.dk-skeleton-form__grid--cols-1 {
  grid-template-columns: minmax(0, 1fr);
}

.dk-skeleton-form__grid--cols-2 {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.dk-skeleton-form__field {
  display: flex;
  flex-direction: column;
  gap: 7px;
  min-inline-size: 0;
}

.dk-skeleton-form__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

@media (max-width: 680px) {
  .dk-skeleton-form__grid--cols-2 {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
