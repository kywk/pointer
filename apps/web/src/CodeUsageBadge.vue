<script setup lang="ts">
import { computed } from 'vue'
import { codeUsageLabel, codeUsageTone, type CodeUsageVerdict } from './codeUsage'

const {
  verdict = null,
  confidence = null,
  reviewed = false,
  compact = false,
} = defineProps<{
  verdict?: CodeUsageVerdict | null
  confidence?: number | null
  reviewed?: boolean
  compact?: boolean
}>()

// Lists name the verdict in words. A record shows it as a status.
const statusTones = { danger: 'danger', warn: 'warning', safe: 'success', neutral: undefined }
const tone = computed(() => codeUsageTone(verdict))
const label = computed(() => codeUsageLabel(verdict))
const confidenceText = computed(() =>
  typeof confidence === 'number' && Number.isFinite(confidence)
    ? `${Math.round(confidence * 100)}%`
    : '',
)
const suffix = computed(() => {
  if (compact) return ''
  if (verdict === 'not_used') return reviewed ? '人工已確認' : 'AI 研判，待人工確認'
  if (verdict === 'used' && reviewed) return '人工已確認'
  return ''
})
</script>

<template>
  <span class="usage-badge" :class="['tone-' + tone, compact ? 'compact' : 'ds-status']" :data-tone="compact ? undefined : statusTones[tone]">
    <span>{{ label }}</span>
    <span v-if="confidenceText" class="usage-conf">{{ confidenceText }}</span>
    <span v-if="suffix" class="usage-note">（{{ suffix }}）</span>
  </span>
</template>

<style scoped>
.usage-conf { font-variant-numeric: tabular-nums; }
.usage-note { font-weight: 400; }
.compact { font-weight: 600; }
.compact.tone-danger { color: light-dark(#962c1d, var(--ds-danger)); }
.compact.tone-warn { color: light-dark(#8a5200, var(--ds-warning)); }
.compact.tone-safe { color: light-dark(#166d42, var(--ds-success)); }
.compact.tone-neutral { color: var(--color-text-secondary); }
</style>
