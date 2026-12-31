<script setup lang="ts">
import { day } from './labels'
import { states } from './alert'
import type { Digest } from './notification'
import AlertLines from './AlertLines.vue'
import SeverityBadge from './SeverityBadge.vue'

const { digest, weekly } = defineProps<{ digest: Digest; weekly: boolean }>()
</script>

<template>
  <section class="ds-panel">
    <h2>這段期間</h2>
    <dl class="figures">
      <div><dt>新增告警</dt><dd>{{ digest.opened }}</dd></div>
      <div><dt>已結案</dt><dd>{{ digest.closed }}</dd></div>
      <div><dt>期末未結案</dt><dd>{{ digest.unfinished }}</dd></div>
    </dl>
    <p v-if="digest.unfinished" class="muted">未結案：{{ Object.entries(digest.states).map(([state, n]) => states[state] + ' ' + n).join('、') }}</p>
    <p v-else class="muted">沒有未結案的告警。尚未匯入清冊的服務，風險尚未評估。</p>
  </section>
  <section v-if="weekly" class="ds-panel">
    <h2>近八週趨勢</h2>
    <div class="scroll" tabindex="0" role="region" aria-label="近八週趨勢"><table>
      <thead><tr><th>期間</th><th>新增</th><th>結案</th><th>期末未結案</th></tr></thead>
      <tbody><tr v-for="w in digest.trend" :key="w.from"><td>{{ day(w.from) }} 至 {{ day(w.to) }}</td><td>{{ w.opened }}</td><td>{{ w.closed }}</td><td>{{ w.unfinished }}</td></tr></tbody>
    </table></div>
  </section>
  <section v-if="weekly" class="ds-panel">
    <h2>14 天內到期的接受風險</h2>
    <p v-if="!digest.expiring.length">沒有即將到期的項目。</p>
    <AlertLines :items="digest.expiring" />
  </section>
  <section v-if="!weekly" class="ds-panel">
    <h2>新的高風險命中</h2>
    <p v-if="!digest.fresh.length">沒有新的高風險命中。</p>
    <AlertLines :items="digest.fresh" />
  </section>
  <section v-if="digest.pending.length" class="ds-panel">
    <h2>待處理告警</h2>
    <p v-if="digest.unfinished > digest.pending.length" class="muted">只列出前 {{ digest.pending.length }} 筆。<RouterLink to="/alerts">查看全部</RouterLink></p>
    <AlertLines :items="digest.pending" />
  </section>
  <section class="ds-panel">
    <h2>最新嚴重情資</h2>
    <p v-if="!digest.news.length">這段期間沒有新的嚴重情資。</p>
    <article v-for="n in digest.news" :key="n.id" class="record">
      <RouterLink :to="'/vulnerabilities/' + n.key"><strong>{{ n.key }}</strong></RouterLink>{{ ' ' + n.title }}
      <div class="row tags"><SeverityBadge :score="n.score" :kev="n.kev" /></div>
    </article>
  </section>
</template>

<style scoped>
.figures { display: flex; flex-wrap: wrap; gap: 1rem 2.5rem; margin: 1rem 0; }
.figures dd { font-size: 24px; font-weight: 700; }
table { min-width: 28rem; }
</style>
