<script setup lang="ts">
import DkSkeletonBone from './DkSkeletonBone.vue'
import DkSkeletonControl from './DkSkeletonControl.vue'
import DkSkeletonKeyValue from './DkSkeletonKeyValue.vue'

withDefaults(
  defineProps<{
    queueRows?: number
    withMedia?: boolean
    listOnly?: boolean
  }>(),
  {
    queueRows: 5,
    withMedia: false,
    listOnly: false,
  },
)
</script>

<template>
  <div class="dk-skeleton-split" :class="{ 'dk-skeleton-split--list-only': listOnly }" aria-hidden="true">
    <div class="dk-skeleton-split__list">
      <div v-for="idx in queueRows" :key="idx" class="dk-skeleton-split__item">
        <DkSkeletonBone v-if="withMedia" shape="rect" radius="sm" width="84px" height="48px" />
        <div class="dk-skeleton-split__item-body">
          <div class="dk-skeleton-split__pills">
            <DkSkeletonControl kind="badge" width="52px" />
            <DkSkeletonControl kind="badge" width="38px" />
          </div>
          <DkSkeletonBone shape="line" :width="idx % 2 === 0 ? '78%' : '90%'" height="14px" />
          <DkSkeletonBone shape="line" width="54%" height="11px" />
        </div>
      </div>
    </div>

    <div v-if="!listOnly" class="dk-skeleton-split__detail">
      <div class="dk-skeleton-split__detail-head">
        <div class="dk-skeleton-split__detail-titles">
          <div class="dk-skeleton-split__pills">
            <DkSkeletonControl kind="badge" width="60px" />
            <DkSkeletonControl kind="badge" width="48px" />
          </div>
          <DkSkeletonBone shape="line" width="56%" height="22px" />
        </div>
        <div class="dk-skeleton-split__pills">
          <DkSkeletonControl kind="button-sm" width="76px" />
          <DkSkeletonControl kind="button-sm" width="88px" />
        </div>
      </div>

      <DkSkeletonBone v-if="withMedia" shape="rect" radius="lg" width="100%" aspect-ratio="16 / 9" />

      <DkSkeletonKeyValue :items="4" :columns="2" />
    </div>
  </div>
</template>

<style scoped>
.dk-skeleton-split {
  display: grid;
  grid-template-columns: 380px minmax(0, 1fr);
  gap: var(--dk-layout-gap, 18px);
  min-inline-size: 0;
}

.dk-skeleton-split--list-only {
  grid-template-columns: minmax(0, 1fr);
}

.dk-skeleton-split__list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-inline-size: 0;
}

.dk-skeleton-split__item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 11px 13px;
  border-radius: var(--dk-radius-md);
  background: var(--dk-surface-subtle);
}

.dk-skeleton-split__item-body {
  display: flex;
  flex-direction: column;
  gap: 6px;
  flex: 1 1 auto;
  min-inline-size: 0;
}

.dk-skeleton-split__pills {
  display: flex;
  align-items: center;
  gap: 6px;
}

.dk-skeleton-split__detail {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: var(--dk-card-pad-lg, 20px 22px);
  border-radius: var(--dk-radius-lg);
  background: var(--dk-surface-card);
  box-shadow: var(--dk-shadow-card);
  min-inline-size: 0;
}

.dk-skeleton-split__detail-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.dk-skeleton-split__detail-titles {
  display: flex;
  flex-direction: column;
  gap: 8px;
  flex: 1 1 200px;
  min-inline-size: 0;
}

@media (max-width: 960px) {
  .dk-skeleton-split {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
