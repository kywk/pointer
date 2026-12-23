<script setup lang="ts">
import { computed, onMounted, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { reasonText, verdicts, type Assessment } from './assessment'
import { kinds, states, versionStates, type AlertItem } from './alert'

// The only part of a vulnerability that differs between readers.
const { vulnerability } = defineProps<{ vulnerability: string }>()
const session = useSession()
const { run, error } = useTask()
const alerts = shallowRef<Page<AlertItem>>()
const found = shallowRef<Page<Assessment>[]>()
const affected = computed(() => found.value?.flatMap(p => p.items) ?? [])
const total = computed(() => found.value?.reduce((n, p) => n + p.total, 0) ?? 0)
onMounted(() => run(async () => {
  const q = '&limit=20&q=' + encodeURIComponent(vulnerability)
  const [open, ...judged] = await Promise.all([session.api<Page<AlertItem>>('alerts?state=active' + q),
    ...['confirmed', 'suspected'].map(v => session.api<Page<Assessment>>('assessments?verdict=' + v + q))])
  alerts.value = open
  found.value = judged
}))
</script>

<template>
  <section>
    <div class="row spread"><h2>公司內部影響</h2>
      <RouterLink :to="{ path: '/assessments', query: { q: vulnerability } }">全部判定</RouterLink></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="alerts && found">
      <p v-if="!alerts.total && !total">你可查看的服務沒有命中這個漏洞。尚未匯入清冊的服務風險尚未評估，不能視為安全。</p>
      <article v-for="a in alerts.items" :key="a.id" class="record">
        <RouterLink :to="'/alerts/' + a.id"><strong>{{ a.service.name }}</strong></RouterLink>
        <div class="row tags"><span class="tag" :class="{ alarm: a.urgency === 'immediate' }">{{ states[a.state] }}</span>
          <span>{{ kinds[a.kind] }}{{ a.environment ? ' ' + a.environment.name : '' }}</span>
          <span v-for="v in a.versions" :key="v.id">{{ v.name }} {{ versionStates[v.state] }}</span>
          <span>{{ a.assignee ? '負責人 ' + a.assignee.name : '尚無負責人' }}</span></div>
      </article>
      <p v-if="alerts.total > alerts.items.length"><RouterLink :to="{ path: '/alerts', query: { q: vulnerability } }">查看全部 {{ alerts.total }} 筆告警</RouterLink></p>
      <template v-if="affected.length"><h3>命中的元件</h3>
        <article v-for="x in affected" :key="x.id" class="record">
          <RouterLink :to="'/assessments/' + x.id">{{ x.service.name }} · {{ x.component?.name }} {{ x.component?.version || '缺少版本' }}</RouterLink>
          <div class="row tags"><span class="tag" :class="{ alarm: x.verdict === 'confirmed' }">{{ verdicts[x.verdict] }}</span>
            <span>建置 {{ x.build.name }}</span><span>{{ reasonText(x.reason) }}</span></div>
        </article></template>
    </template>
  </section>
</template>

<style scoped>
h3 { font-size: 1rem; margin: 1.4rem 0 .5rem; }
</style>
