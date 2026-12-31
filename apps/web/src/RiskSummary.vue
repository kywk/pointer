<script setup lang="ts">
import { unassessed, type Service } from './exposure'

// A missing comparison must never read as an absent risk.
const { alerts, comparison } = defineProps<{ alerts: Service['alerts']; comparison: Service['comparison'] }>()
</script>

<template>
  <span v-if="alerts.immediate" class="ds-status" data-tone="danger">立即處理 {{ alerts.immediate }}</span>
  <span v-if="alerts.other" class="ds-status">其他未結 {{ alerts.other }}</span>
  <span v-if="comparison !== 'done'" class="ds-status">{{ unassessed[comparison] }}</span>
  <span v-else-if="!alerts.immediate && !alerts.other">沒有未結告警</span>
</template>
