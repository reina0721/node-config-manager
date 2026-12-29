<script setup lang="ts">
defineProps<{
  mode: 'light' | 'dark' | 'system'
}>()
</script>

<template>
  <span class="dk-theme-illus" :class="`dk-theme-illus--${mode}`" aria-hidden="true">
    <!-- Base surface (Light for 'light', Dark for 'dark' & 'system') -->
    <span
      class="dk-theme-illus__scene"
      :class="mode === 'light' ? 'dk-theme-illus__scene--light' : 'dk-theme-illus__scene--dark'"
    >
      <span class="dk-theme-illus__rail">
        <i class="dk-theme-illus__dot dk-theme-illus__dot--accent" />
        <i class="dk-theme-illus__dot" />
        <i class="dk-theme-illus__dot" />
        <i class="dk-theme-illus__slash" />
      </span>
      <span class="dk-theme-illus__stage">
        <span class="dk-theme-illus__top">
          <span class="dk-theme-illus__hero">
            <span class="dk-theme-illus__hero-bar" />
          </span>
          <span class="dk-theme-illus__side">
            <i class="dk-theme-illus__line" />
            <span class="dk-theme-illus__pills">
              <i /><i /><i /><i /><i /><i />
            </span>
            <span class="dk-theme-illus__author">
              <i class="dk-theme-illus__avatar" />
              <i class="dk-theme-illus__name" />
            </span>
          </span>
        </span>
        <span class="dk-theme-illus__grid">
          <i /><i /><i /><i />
        </span>
      </span>
    </span>

    <!-- Diagonal Light overlay for 'system' (50/50 split like KIRAKIRA) -->
    <span v-if="mode === 'system'" class="dk-theme-illus__scene dk-theme-illus__scene--light dk-theme-illus__scene--split">
      <span class="dk-theme-illus__rail">
        <i class="dk-theme-illus__dot dk-theme-illus__dot--accent" />
        <i class="dk-theme-illus__dot" />
        <i class="dk-theme-illus__dot" />
        <i class="dk-theme-illus__slash" />
      </span>
      <span class="dk-theme-illus__stage">
        <span class="dk-theme-illus__top">
          <span class="dk-theme-illus__hero">
            <span class="dk-theme-illus__hero-bar" />
          </span>
          <span class="dk-theme-illus__side">
            <i class="dk-theme-illus__line" />
            <span class="dk-theme-illus__pills">
              <i /><i /><i /><i /><i /><i />
            </span>
            <span class="dk-theme-illus__author">
              <i class="dk-theme-illus__avatar" />
              <i class="dk-theme-illus__name" />
            </span>
          </span>
        </span>
        <span class="dk-theme-illus__grid">
          <i /><i /><i /><i />
        </span>
      </span>
    </span>
  </span>
</template>

<style scoped>
.dk-theme-illus {
  position: relative;
  display: block;
  aspect-ratio: 16 / 9.2;
  inline-size: 100%;
  overflow: hidden;
  border-radius: inherit;
}

.dk-theme-illus__scene {
  position: absolute;
  inset: 0;
  display: grid;
  grid-template-columns: 11% 1fr;
  padding: 6px;
  gap: 6px;
}

.dk-theme-illus__scene--light {
  --ti-bg: #f5f6f8;
  --ti-card: #ffffff;
  --ti-block: #dfe2e7;
  --ti-muted: #c8ccd4;
  --ti-ink: #343741;
  background: var(--ti-bg);
}

.dk-theme-illus__scene--dark {
  --ti-bg: #17171b;
  --ti-card: #222228;
  --ti-block: #36363f;
  --ti-muted: #4a4a55;
  --ti-ink: #e5e5ec;
  background: var(--ti-bg);
}

.dk-theme-illus__scene--split {
  clip-path: polygon(0 0, 75% 0, 25% 100%, 0 100%);
}

.dk-theme-illus__rail {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 5px;
  padding-block: 5px;
  border-radius: 5px;
  background: var(--ti-card);
}

.dk-theme-illus__dot {
  display: block;
  width: 5px;
  height: 5px;
  border-radius: 999px;
  background: var(--ti-ink);
  opacity: 0.72;
}

.dk-theme-illus__dot--accent {
  background: var(--md-sys-color-primary);
  opacity: 1;
}

.dk-theme-illus__slash {
  margin-block-start: auto;
  display: block;
  width: 10px;
  height: 8px;
  border-radius: 2px;
  background: linear-gradient(
    -35deg,
    transparent 38%,
    var(--md-sys-color-primary) 40%,
    var(--md-sys-color-primary) 58%,
    transparent 60%
  );
  opacity: 0.85;
}

.dk-theme-illus__stage {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.dk-theme-illus__top {
  flex: 1.35;
  display: grid;
  grid-template-columns: 1.55fr 1fr;
  gap: 6px;
  min-height: 0;
}

.dk-theme-illus__hero {
  position: relative;
  display: flex;
  flex-direction: column;
  justify-content: flex-end;
  padding: 5px;
  border-radius: 6px;
  background: var(--ti-block);
}

.dk-theme-illus__hero-bar {
  display: block;
  width: 56%;
  height: 3.5px;
  border-radius: 999px;
  background: var(--md-sys-color-primary);
}

.dk-theme-illus__side {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 4px;
  padding: 5px;
  border-radius: 6px;
  background: var(--ti-card);
}

.dk-theme-illus__line {
  display: block;
  height: 4px;
  width: 78%;
  border-radius: 999px;
  background: var(--ti-block);
}

.dk-theme-illus__pills {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 3px;
}

.dk-theme-illus__pills i {
  display: block;
  height: 7px;
  border-radius: 999px;
  background: color-mix(in srgb, var(--md-sys-color-primary) 78%, var(--ti-card));
}

.dk-theme-illus__author {
  display: flex;
  align-items: center;
  gap: 4px;
}

.dk-theme-illus__avatar {
  display: block;
  width: 8px;
  height: 8px;
  border-radius: 999px;
  background: var(--ti-muted);
  flex-shrink: 0;
}

.dk-theme-illus__name {
  display: block;
  height: 4px;
  width: 58%;
  border-radius: 999px;
  background: var(--ti-ink);
  opacity: 0.8;
}

.dk-theme-illus__grid {
  flex: 0.78;
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 5px;
  min-height: 0;
}

.dk-theme-illus__grid i {
  display: block;
  border-radius: 4px;
  background: var(--ti-block);
}
</style>
