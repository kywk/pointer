<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { usePaged } from './usePaged'
import { time } from './labels'
import { urgencies } from './assessment'
import { kinds, standings, states, type AlertItem } from './alert'
import { codeUsageFilterOptions } from './codeUsage'
import CodeUsageBadge from './CodeUsageBadge.vue'
import SeverityBadge from './SeverityBadge.vue'

const route = useRoute()
const router = useRouter()
const { page, items, busy, load, more, status } = usePaged<AlertItem>('alerts')
const read = (name: string) => String(route.query[name] ?? '')
const query = shallowRef('')
const state = shallowRef('')
const urgency = shallowRef('')
const kind = shallowRef('')
const severity = shallowRef('')
const codeUsage = shallowRef('')
const mine = shallowRef(false)
const pending = shallowRef(false)

const severityOptions = [
  { value: 'critical', label: '嚴重（9.0–10.0）' },
  { value: 'high', label: '重（7.0–8.9）' },
  { value: 'medium', label: '中（4.0–6.9）' },
  { value: 'low', label: '輕（0.1–3.9）' },
  { value: 'unscored', label: 'CVSS 未評分' },
]

// The address holds the filters. Without one, only unfinished alerts show.
watch(() => route.query, () => {
  query.value = read('q')
  state.value = read('state') || 'active'
  urgency.value = read('urgency')
  kind.value = read('kind')
  severity.value = read('severity')
  codeUsage.value = read('codeUsage')
  mine.value = !!read('mine')
  pending.value = !!read('pending')
  load({
    q: query.value,
    state: state.value === 'all' ? '' : state.value,
    urgency: urgency.value,
    kind: kind.value,
    severity: severity.value,
    codeUsage: codeUsage.value,
    mine: read('mine'),
    pending: read('pending'),
    service: read('service'),
  })
}, { immediate: true })
// "All states" alone hides nothing.
const filtered = computed(() =>
  ['q', 'urgency', 'kind', 'severity', 'codeUsage', 'mine', 'pending', 'service'].some(read)
  || !['', 'all'].includes(read('state')),
)
function search() {
  const filters = {
    ...route.query,
    q: query.value,
    state: state.value === 'active' ? '' : state.value,
    urgency: urgency.value,
    kind: kind.value,
    severity: severity.value,
    codeUsage: codeUsage.value,
    mine: mine.value ? '1' : '',
    pending: pending.value ? '1' : '',
  }
  router.push({ query: Object.fromEntries(Object.entries(filters).filter(([, value]) => value)) })
}
</script>

<template>
  <h1>告警與處理</h1>
  <section>
    <search>
      <form class="row filters" @submit.prevent="search">
        <label class="full">漏洞編號<input v-model.trim="query" type="search" autocorrect="off" spellcheck="false" /></label>
        <label class="full">處理狀態<select v-model="state" @change="search"><option value="active">未結案</option><option value="all">全部</option>
          <option v-for="(name, value) in states" :key="value" :value="value">{{ name }}</option></select></label>
        <label>處理時機<select v-model="urgency" @change="search"><option value="">全部</option>
          <option v-for="value in ['immediate', 'daily', 'watch']" :key="value" :value="value">{{ urgencies[value] }}</option></select></label>
        <label>類型<select v-model="kind" @change="search"><option value="">全部</option>
          <option v-for="(name, value) in kinds" :key="value" :value="value">{{ name }}</option></select></label>
        <label>嚴重度<select v-model="severity" @change="search"><option value="">全部</option>
          <option v-for="opt in severityOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option></select></label>
        <label>程式碼使用<select v-model="codeUsage" @change="search"><option value="">全部</option>
          <option v-for="opt in codeUsageFilterOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option></select></label>
        <label class="check"><input v-model="mine" type="checkbox" @change="search" /> 由我負責</label>
        <label class="check"><input v-model="pending" type="checkbox" @change="search" /> 等待核准</label>
        <button :disabled="busy">篩選</button>
      </form>
    </search>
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
        <span class="tag">{{ states[a.state] }}</span>
        <span v-if="a.pending" class="tag">等待核准接受風險</span>
        <span v-if="standings[a.standing] && !a.closedAt" class="tag">{{ standings[a.standing] }}</span>
        <span>{{ a.environment ? '正式環境 ' + a.environment.name : '建置版本預警' }}</span>
        <span>版本 {{ a.versions.map(v => v.version).join('、') }}</span>
        <span>{{ a.assignee ? '負責人 ' + a.assignee.name : '尚無負責人' }}</span><span>{{ time(a.openedAt) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
@media (max-width: 640px) {
  .filters { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .filters .full, .filters button { grid-column: 1 / -1; }
  .filters button { min-height: 40px; }
}
</style>
