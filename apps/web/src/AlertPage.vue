<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRoute } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import { time } from './labels'
import { urgencies } from './assessment'
import { kinds, standings, states, type AlertItem } from './alert'
import { codeUsageFilterOptions } from './codeUsage'
import CodeUsageBadge from './CodeUsageBadge.vue'
import SeverityBadge from './SeverityBadge.vue'

const route = useRoute()
const { page, items, busy, load, more, status } = usePaged<AlertItem>('alerts')
// Without a condition, only unfinished alerts show.
const { form, read, apply: search } = useFilters(
  ['q', 'state', 'urgency', 'kind', 'severity', 'codeUsage', 'mine', 'pending'], { state: 'active' })

const severityOptions = [
  { value: 'critical', label: '嚴重（9.0–10.0）' },
  { value: 'high', label: '重（7.0–8.9）' },
  { value: 'medium', label: '中（4.0–6.9）' },
  { value: 'low', label: '輕（0.1–3.9）' },
  { value: 'unscored', label: 'CVSS 未評分' },
]

watch(() => route.query, () => {
  load({ ...form, state: form.state === 'all' ? '' : form.state, service: read('service') })
}, { immediate: true })
// "All states" alone hides nothing.
const filtered = computed(() =>
  ['q', 'urgency', 'kind', 'severity', 'codeUsage', 'mine', 'pending', 'service'].some(read)
  || !['', 'all'].includes(read('state')),
)
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">告警與處理</h1></header>
  <search>
    <form class="ds-toolbar filters" @submit.prevent="search">
      <label class="full">漏洞編號<input v-model.trim="form.q" type="search" autocorrect="off" spellcheck="false" /></label>
      <label class="full">處理狀態<select v-model="form.state" @change="search"><option value="active">未結案</option><option value="all">全部</option>
        <option v-for="(name, value) in states" :key="value" :value="value">{{ name }}</option></select></label>
      <label>處理時機<select v-model="form.urgency" @change="search"><option value="">全部</option>
        <option v-for="value in ['immediate', 'daily', 'watch']" :key="value" :value="value">{{ urgencies[value] }}</option></select></label>
      <label>類型<select v-model="form.kind" @change="search"><option value="">全部</option>
        <option v-for="(name, value) in kinds" :key="value" :value="value">{{ name }}</option></select></label>
      <label class="roomy">嚴重度<select v-model="form.severity" @change="search"><option value="">全部</option>
        <option v-for="opt in severityOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option></select></label>
      <label class="wide">程式碼使用<select v-model="form.codeUsage" @change="search"><option value="">全部</option>
        <option v-for="opt in codeUsageFilterOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option></select></label>
      <div class="row more">
        <label class="check ds-check"><input v-model="form.mine" type="checkbox" true-value="1" false-value="" @change="search" /> 由我負責</label>
        <label class="check ds-check"><input v-model="form.pending" type="checkbox" true-value="1" false-value="" @change="search" /> 等待核准</label>
        <button :disabled="busy">篩選</button>
      </div>
    </form>
  </search>
  <section class="ds-panel">
    <p v-if="route.query.service" class="muted">只顯示指定的服務。<RouterLink to="/alerts">查看全部</RouterLink></p>
    <ListStatus v-bind="status" unit="筆告警">
      <RouterLink v-if="filtered" to="/alerts">清除條件</RouterLink>
    </ListStatus>
    <template v-if="page && !page.total">
      <p v-if="filtered">沒有符合篩選條件的告警。</p>
      <p v-else>{{ read('state') === 'all' ? '目前沒有任何告警。' : '目前沒有未結案的告警。' }}尚未匯入清冊的服務，風險尚未評估。</p>
    </template>
    <article v-for="a in items" :key="a.id" class="record">
      <RouterLink :to="'/alerts/' + a.id"><strong><span class="mono">{{ a.vulnerability.key }}</span> · {{ a.service.name }}</strong></RouterLink>
      <div class="row tags">
        <SeverityBadge :score="a.score" :kev="a.kev" :urgency="a.urgency" :closed="Boolean(a.closedAt)" />
        <CodeUsageBadge :verdict="a.codeUsageVerdict" compact />
        <span class="ds-status">{{ states[a.state] }}</span>
        <span v-if="a.pending" class="ds-status">等待核准接受風險</span>
        <span v-if="standings[a.standing] && !a.closedAt" class="ds-status">{{ standings[a.standing] }}</span>
        <span>{{ a.environment ? '正式環境 ' + a.environment.name : '建置版本預警' }}</span>
        <span>版本 {{ a.versions.map(v => v.version).join('、') }}</span>
        <span>{{ a.assignee ? '負責人 ' + a.assignee.name : '尚無負責人' }}</span><span>{{ time(a.openedAt) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.more { flex: 0 0 100%; }
@media (max-width: 640px) {
  .filters { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .filters .full, .more { grid-column: 1 / -1; }
  .filters label:not(.check) { max-width: none; }
  .ds-toolbar.filters button { width: 100%; }
}
@media (max-width: 480px) {
  .filters :is(.wide, .roomy) { grid-column: 1 / -1; }
}
</style>
