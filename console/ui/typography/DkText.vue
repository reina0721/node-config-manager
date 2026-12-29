<script setup lang="ts">
withDefaults(
  defineProps<{
    as?: 'span' | 'p' | 'div' | 'strong' | 'small' | 'h2' | 'h3' | 'code'
    variant?: 'section-title' | 'card-title' | 'body' | 'body-strong' | 'caption' | 'label' | 'mono'
    tone?: 'default' | 'muted' | 'primary' | 'success' | 'warning' | 'danger' | 'info'
    tabular?: boolean
    truncate?: boolean
    lines?: 1 | 2 | 3
  }>(),
  {
    as: 'span',
    variant: 'body',
    tone: 'default',
    tabular: false,
    truncate: false,
    lines: undefined,
  },
)
</script>

<template>
  <component
    :is="as"
    class="dk-text"
    :class="[
      `dk-text--${variant}`,
      `dk-text--tone-${tone}`,
      {
        'dk-tabular': tabular,
        'dk-text--truncate': truncate && !lines,
        [`dk-text--clamp-${lines}`]: Boolean(lines),
      },
    ]"
  >
    <slot />
  </component>
</template>

<style scoped>
.dk-text {
  margin: 0;
  min-inline-size: 0;
}

.dk-text--section-title {
  font-size: var(--dk-text-md);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
  letter-spacing: -0.012em;
}

.dk-text--card-title {
  font-size: var(--dk-text-subhead);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
}

.dk-text--body {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-regular);
  line-height: var(--dk-leading-normal);
}

.dk-text--body-strong {
  font-size: var(--dk-text-body);
  font-weight: var(--dk-weight-semibold);
  line-height: var(--dk-leading-snug);
}

.dk-text--caption {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-regular);
  line-height: var(--dk-leading-snug);
}

.dk-text--label {
  font-size: var(--dk-text-xs);
  font-weight: var(--dk-weight-medium);
  line-height: var(--dk-leading-snug);
}

.dk-text--mono {
  font-family: var(--dk-font-mono);
  font-size: var(--dk-text-xs);
  line-height: var(--dk-leading-snug);
}

.dk-text--tone-default {
  color: var(--md-sys-color-on-surface);
}

.dk-text--tone-muted {
  color: var(--md-sys-color-on-surface-variant);
}

.dk-text--tone-primary {
  color: var(--md-sys-color-primary);
}

.dk-text--tone-success {
  color: var(--dk-color-success);
}

.dk-text--tone-warning {
  color: var(--dk-color-warning);
}

.dk-text--tone-danger {
  color: var(--md-sys-color-error);
}

.dk-text--tone-info {
  color: var(--dk-color-info);
}

.dk-text--truncate {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.dk-text--clamp-1,
.dk-text--clamp-2,
.dk-text--clamp-3 {
  display: -webkit-box;
  -webkit-box-orient: vertical;
  overflow: hidden;
  overflow-wrap: anywhere;
}

.dk-text--clamp-1 {
  -webkit-line-clamp: 1;
}

.dk-text--clamp-2 {
  -webkit-line-clamp: 2;
}

.dk-text--clamp-3 {
  -webkit-line-clamp: 3;
}
</style>
