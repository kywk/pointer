<script setup lang="ts">
import { unassessed, type Service } from './exposure'
import { t } from './i18n'

// A missing comparison must never read as an absent risk.
const { alerts, comparison } = defineProps<{ alerts: Service['alerts']; comparison: Service['comparison'] }>()
</script>

<template>
  <span v-if="alerts.immediate" class="ds-status" data-tone="danger">{{ t('overview.immediate3', { immediate: alerts.immediate }) }}</span>
  <span v-if="alerts.other" class="ds-status">{{ t('overview.otherOpen', { other: alerts.other }) }}</span>
  <span v-if="comparison !== 'done'" class="ds-status">{{ unassessed[comparison] }}</span>
  <span v-else-if="!alerts.immediate && !alerts.other">{{ t('overview.noOpenAlerts') }}</span>
</template>
