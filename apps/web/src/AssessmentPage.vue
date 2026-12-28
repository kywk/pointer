<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import ListStatus from './ListStatus.vue'
import { usePaged } from './usePaged'
import { time } from './labels'
import { categories } from './inventory'
import { reasonText, urgencies, verdicts, type Assessment } from './assessment'
import { codeUsageFilterOptions } from './codeUsage'
import BatchReview from './BatchReview.vue'
import CodeUsageBadge from './CodeUsageBadge.vue'
import SeverityBadge from './SeverityBadge.vue'

const route = useRoute()
const router = useRouter()
const session = useSession()
const { page, items, busy, load, more, status } = usePaged<Assessment>('assessments')
const read = (name: string) => String(route.query[name] ?? '')
const query = shallowRef('')
const verdict = shallowRef('')
const urgency = shallowRef('')
const codeUsage = shallowRef('')
const selected = shallowRef<number[]>([])
// Disputes about one vulnerability often repeat across services.
const reviewing = computed(() => session.security && route.query.verdict === 'suspected')
// The address holds the filters, so that a view can be shared and revisited.
watch(() => route.query, () => {
  query.value = read('q')
  verdict.value = read('verdict')
  urgency.value = read('urgency')
  codeUsage.value = read('codeUsage')
  selected.value = []
  load({
    q: query.value,
    verdict: verdict.value,
    urgency: urgency.value,
    codeUsage: codeUsage.value,
    reason: read('reason'),
    service: read('service'),
    sbom: read('sbom'),
  })
}, { immediate: true })
function search() {
  const filters = {
    ...route.query,
    q: query.value,
    verdict: verdict.value,
    urgency: urgency.value,
    codeUsage: codeUsage.value,
  }
  router.push({ query: Object.fromEntries(Object.entries(filters).filter(([, value]) => value)) })
}
</script>

<template>
  <h1>風險判定</h1>
  <section>
    <search>
      <form class="row filters" @submit.prevent="search">
        <label>漏洞編號或元件名稱<input v-model.trim="query" type="search" autocorrect="off" spellcheck="false" /></label>
        <label>判定<select v-model="verdict"><option value="">全部</option>
          <option v-for="(name, value) in verdicts" :key="value" :value="value">{{ name }}</option></select></label>
        <label>處理時機<select v-model="urgency"><option value="">全部</option>
          <option v-for="value in ['immediate', 'daily', 'watch']" :key="value" :value="value">{{ urgencies[value] }}</option></select></label>
        <label>程式碼使用<select v-model="codeUsage"><option value="">全部</option>
          <option v-for="opt in codeUsageFilterOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option></select></label>
        <button :disabled="busy">篩選</button>
      </form>
    </search>
    <p v-if="route.query.service || route.query.sbom" class="muted">只顯示指定的{{ route.query.sbom ? '清冊' : '服務' }}。<RouterLink to="/assessments">查看全部</RouterLink></p>
    <ListStatus v-bind="status" unit="筆判定">
      <RouterLink v-if="route.query.q || route.query.verdict || route.query.urgency || route.query.codeUsage || route.query.reason" :to="{ query: { service: route.query.service, sbom: route.query.sbom } }">清除條件</RouterLink>
    </ListStatus>
    <p v-if="page && !page.total">目前沒有符合的判定。尚未匯入清冊的服務，風險尚未評估。</p>
    <p v-if="reviewing && page?.total" class="muted">勾選相同情況的判定，可一次覆核。先以漏洞編號篩選較容易核對。</p>
    <BatchReview v-if="reviewing && selected.length" :ids="selected" @saved="selected = []; load()" />
    <article v-for="a in items" :key="a.id" class="record">
      <input v-if="reviewing" v-model="selected" type="checkbox" :value="a.id" :disabled="!selected.includes(a.id) && selected.length >= 100"
        :aria-label="'選取 ' + a.vulnerability?.key + ' ' + a.service.name + ' ' + a.build.name" class="pick" />
      <RouterLink :to="'/assessments/' + a.id"><strong>{{ a.vulnerability?.key ?? '資料缺口' }} · {{ a.component ? a.component.name + ' ' + (a.component.version || '缺少版本') : categories[a.category] }}</strong></RouterLink>
      <div class="row tags">
        <span class="tag" :class="{ alarm: a.verdict === 'confirmed' }">{{ verdicts[a.verdict] }}</span>
        <SeverityBadge v-if="a.vulnerability" :score="a.score" :kev="a.kev" :urgency="a.urgency" :show-unscored="a.verdict !== 'not_affected'" />
        <CodeUsageBadge v-if="a.verdict === 'confirmed' || a.codeUsageVerdict" :verdict="a.codeUsageVerdict" compact />
        <span v-if="a.disputed" class="tag">來源爭議</span><span v-if="a.exempt" class="tag">歷史版本，免發預警</span>
        <span>{{ a.service.name }} · 建置 {{ a.build.name }} · 版本 {{ a.build.version }}</span><span>{{ time(a.createdAt) }}</span>
      </div>
      <p class="muted">{{ reasonText(a.reason) }}</p>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
  <p v-if="!session.security && !session.user?.memberships.length" class="muted">加入團隊後才能查看該團隊的判定。</p>
</template>

<style scoped>
.pick { margin-right: .6rem; }
</style>
