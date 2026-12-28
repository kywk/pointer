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
  <span class="tag usage-badge" :class="'tone-' + tone">
    <span>{{ label }}</span>
    <span v-if="confidenceText" class="usage-conf">{{ confidenceText }}</span>
    <span v-if="suffix" class="usage-note">（{{ suffix }}）</span>
  </span>
</template>

<style scoped>
.usage-badge {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
}

.usage-conf {
  font-variant-numeric: tabular-nums;
}

.usage-note {
  font-weight: 500;
}

.tone-danger {
  color: #8d2a1b;
  background: #fde6de;
}

.tone-warn {
  color: #965800;
  background: #fff4d6;
}

.tone-safe {
  color: #166d42;
  background: #e6f5ec;
}

.tone-neutral {
  color: #58677a;
  background: #f1f4f8;
}
</style>
