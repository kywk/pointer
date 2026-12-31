<script setup lang="ts">
import { t } from './i18n'
withDefaults(defineProps<{ rows?: number; compact?: boolean; label?: string }>(), {
  rows: 4,
  compact: false,
  get label() { return t('ui.loading2') },
})
</script>

<template>
  <div class="skeleton-wrap" role="status" :aria-label="label" aria-busy="true">
    <span class="sr-only">{{ label }}</span>
    <div v-for="i in rows" :key="i" class="skeleton-row" :class="{ compact }">
      <div class="skeleton-line primary" :style="{ width: (52 + ((i * 17) % 34)) + '%' }" />
      <div v-if="!compact" class="skeleton-line secondary" :style="{ width: (35 + ((i * 13) % 40)) + '%' }" />
    </div>
  </div>
</template>

<style scoped>
.skeleton-wrap { display: grid; gap: 12px; padding: 8px 0; }
.skeleton-row { display: grid; gap: 8px; padding: 12px 0; border-bottom: 1px solid light-dark(#eef2f6, var(--ds-dark-line)); }
.skeleton-row:last-child { border-bottom: 0; }
.skeleton-row.compact { padding: 6px 0; border-bottom: 0; }
.skeleton-line {
  height: 14px;
  border-radius: 6px;
  background: light-dark(#edf1f6, var(--ds-dark-neutral));
}
.skeleton-line.secondary { height: 11px; opacity: 0.75; }
.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
</style>
