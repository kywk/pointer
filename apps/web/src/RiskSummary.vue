<script setup lang="ts">
import type { Service } from './exposure'

// An absent inventory must never read as an absent risk.
const { alerts, assessed = true } = defineProps<{ alerts: Service['alerts']; assessed?: boolean }>()
</script>

<template>
  <span v-if="alerts.immediate" class="tag alarm">立即處理 {{ alerts.immediate }}</span>
  <span v-if="alerts.other" class="tag">其他未結 {{ alerts.other }}</span>
  <span v-if="!assessed" class="tag">尚未匯入清冊，風險未評估</span>
  <span v-else-if="!alerts.immediate && !alerts.other">沒有未結告警</span>
</template>
