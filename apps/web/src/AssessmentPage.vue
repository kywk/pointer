<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { usePaged } from './usePaged'
import { time } from './labels'
import { categories } from './inventory'
import { reasonText, urgencies, verdicts, type Assessment } from './assessment'

const route = useRoute()
const router = useRouter()
const session = useSession()
const { page, items, busy, error, load, more } = usePaged<Assessment>('assessments')
const read = (name: string) => String(route.query[name] ?? '')
const query = shallowRef('')
const verdict = shallowRef('')
const urgency = shallowRef('')
// The address holds the filters, so that a view can be shared and revisited.
watch(() => route.query, () => {
  query.value = read('q')
  verdict.value = read('verdict')
  urgency.value = read('urgency')
  load({ q: query.value, verdict: verdict.value, urgency: urgency.value, service: read('service'), sbom: read('sbom') })
}, { immediate: true })
function search() {
  const filters = { ...route.query, q: query.value, verdict: verdict.value, urgency: urgency.value }
  router.push({ query: Object.fromEntries(Object.entries(filters).filter(([, value]) => value)) })
}
</script>

<template>
  <h1>風險判定</h1>
  <p v-if="error" role="alert">{{ error }}</p>
  <section>
    <search>
      <form class="row filters" @submit.prevent="search">
        <label>漏洞編號或元件名稱<input v-model.trim="query" type="search" autocorrect="off" spellcheck="false" /></label>
        <label>判定<select v-model="verdict"><option value="">全部</option>
          <option v-for="(name, value) in verdicts" :key="value" :value="value">{{ name }}</option></select></label>
        <label>處理時機<select v-model="urgency"><option value="">全部</option>
          <option v-for="value in ['immediate', 'daily', 'watch']" :key="value" :value="value">{{ urgencies[value] }}</option></select></label>
        <button :disabled="busy">篩選</button>
      </form>
    </search>
    <p v-if="route.query.service || route.query.sbom" class="muted">只顯示指定的{{ route.query.sbom ? '清冊' : '服務' }}。<RouterLink to="/assessments">查看全部</RouterLink></p>
    <p v-if="page" class="muted" role="status">共 {{ page.total }} 筆判定</p>
    <p v-if="page && !page.total">目前沒有符合的判定。尚未匯入清冊的服務，風險尚未評估。</p>
    <article v-for="a in items" :key="a.id" class="record">
      <RouterLink :to="'/assessments/' + a.id"><strong>{{ a.vulnerability?.key ?? '資料缺口' }} · {{ a.component ? a.component.name + ' ' + (a.component.version || '缺少版本') : categories[a.category] }}</strong></RouterLink>
      <div class="row tags">
        <span class="tag" :class="{ alarm: a.verdict === 'confirmed' }">{{ verdicts[a.verdict] }}</span>
        <span v-if="a.urgency !== 'none'" class="tag" :class="{ alarm: a.urgency === 'immediate' }">{{ urgencies[a.urgency] }}</span>
        <span v-if="a.kev" class="tag alarm">已遭利用</span><span v-if="a.disputed" class="tag">來源爭議</span><span v-if="a.exempt" class="tag">歷史版本，免發預警</span>
        <span v-if="a.score !== null">CVSS {{ a.score.toFixed(1) }}</span>
        <span>{{ a.service.name }} · 建置 {{ a.build.name }} · 版本 {{ a.build.version }}</span><span>{{ time(a.createdAt) }}</span>
      </div>
      <p class="muted">{{ reasonText(a.reason) }}</p>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
  <p v-if="!session.security && !session.user?.memberships.length" class="muted">加入團隊後才能查看該團隊的判定。</p>
</template>
