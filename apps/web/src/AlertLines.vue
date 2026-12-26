<script setup lang="ts">
import { time } from './labels'
import { urgencies } from './assessment'
import { states } from './alert'
import { events, type AlertLine } from './notification'

const { items } = defineProps<{ items: AlertLine[] }>()
</script>

<template>
  <article v-for="a in items" :key="a.id" class="record alert-line">
    <RouterLink :to="'/alerts/' + a.id"><strong>{{ a.vulnerability.key }} · {{ a.service.name }}</strong></RouterLink>
    <div class="row tags">
      <span v-if="a.event && events[a.event]" class="tag">{{ events[a.event] }}</span>
      <span class="tag" :class="{ alarm: a.urgency === 'immediate' && !a.closedAt }">{{ urgencies[a.urgency] }}</span>
      <span class="tag">目前 {{ states[a.state] }}</span>
      <span v-if="a.kev" class="tag alarm">已遭利用</span><span v-if="a.score !== null">CVSS {{ a.score.toFixed(1) }}</span>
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
