<script setup lang="ts">
withDefaults(defineProps<{ rows?: number; compact?: boolean; label?: string }>(), {
  rows: 4,
  compact: false,
  label: '載入中',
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
.skeleton-row { display: grid; gap: 8px; padding: 12px 0; border-bottom: 1px solid #eef2f6; }
.skeleton-row:last-child { border-bottom: 0; }
.skeleton-row.compact { padding: 6px 0; border-bottom: 0; }
.skeleton-line {
  height: 14px;
  border-radius: 6px;
  background: linear-gradient(90deg, #edf1f6 25%, #f6f8fb 50%, #edf1f6 75%);
  background-size: 200% 100%;
  animation: shimmer 1.4s ease-in-out infinite;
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
@keyframes shimmer {
  0% { background-position: 200% 0; }
  100% { background-position: -200% 0; }
}
@media (prefers-reduced-motion: reduce) {
  .skeleton-line { animation: none; background: #edf1f6; }
}
</style>
