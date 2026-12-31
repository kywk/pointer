<script setup lang="ts">
import { day } from './labels'
import type { Overview } from './reading'

const { teams } = defineProps<{ teams: NonNullable<Overview['teams']> }>()
const change = (now: number, before: number) => now === before ? '持平' : now > before ? '增加 ' + (now - before) : '減少 ' + (before - now)
</script>

<template>
  <section class="ds-panel">
    <h2>各團隊未修復告警</h2>
    <p v-if="!teams.length">目前沒有未修復的告警。</p>
    <div v-else class="scroll" tabindex="0" role="region" aria-label="各團隊未修復告警"><table>
      <thead><tr><th>團隊</th><th>未修復</th><th>較 7 天前</th><th>須立即處理</th><th>尚未接手</th><th>接受風險</th><th>最早發現</th></tr></thead>
      <tbody><tr v-for="t in teams" :key="t.team?.id ?? 0"><td>{{ t.team?.name ?? '未指定團隊' }}</td><td>{{ t.unfinished }}</td><td>{{ change(t.unfinished, t.before) }}</td>
        <td>{{ t.immediate }}</td><td>{{ t.waiting }}</td><td>{{ t.accepted }}</td><td>{{ day(t.oldest) }}</td></tr></tbody>
    </table></div>
  </section>
</template>
