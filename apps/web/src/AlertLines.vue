<script setup lang="ts">
import { time } from './labels'
import { states } from './alert'
import { events, type AlertLine } from './notification'
import CodeUsageBadge from './CodeUsageBadge.vue'
import SeverityBadge from './SeverityBadge.vue'

const { items } = defineProps<{ items: AlertLine[] }>()
</script>

<template>
  <article v-for="a in items" :key="a.id" class="record alert-line">
    <RouterLink :to="'/alerts/' + a.id"><strong><span class="mono">{{ a.vulnerability.key }}</span> · {{ a.service.name }}</strong></RouterLink>
    <div class="row tags">
      <span v-if="a.event && events[a.event]" class="ds-status">{{ events[a.event] }}</span>
      <SeverityBadge :score="a.score" :kev="a.kev" :urgency="a.urgency" :closed="Boolean(a.closedAt)" />
      <span class="ds-status">目前 {{ states[a.state] }}</span>
      <CodeUsageBadge :verdict="a.codeUsageVerdict" compact />
      <span>{{ a.environment ? '正式環境 ' + a.environment : '建置版本預警' }}</span>
      <span>{{ a.assignee ? '負責人 ' + a.assignee.name : '尚無負責人' }}</span>
      <span v-if="a.acceptedUntil">接受風險至 {{ time(a.acceptedUntil) }}</span><span v-else>{{ time(a.openedAt) }}</span>
    </div>
  </article>
</template>

<style scoped>
@container (min-width: 950px) {
  .alert-line { display: grid; grid-template-columns: minmax(220px, 1fr) 3fr; align-items: center; gap: 16px; }
  .alert-line .tags { margin: 0; }
}
</style>
