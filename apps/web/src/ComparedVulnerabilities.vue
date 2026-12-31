<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { usePaged } from './usePaged'
import { states } from './alert'
import { verdicts } from './assessment'
import { vulnerabilityPath } from './reading'
import { repairText, vulnerabilityChanges, type ComparedVulnerability, type Comparison } from './exposure'
import SeverityBadge from './SeverityBadge.vue'

const { serviceId, query, production } = defineProps<{ serviceId: number; query: string; production: Comparison['production'] }>()
const { page, items, busy, error, load, more } = usePaged<ComparedVulnerability>('services/' + serviceId + '/comparison/vulnerabilities')
const change = shallowRef('')
const search = () => load({ ...Object.fromEntries(new URLSearchParams(query)), change: change.value })
onMounted(search)
const side = (s: ComparedVulnerability['from']) => s ? verdicts[s.verdict] + '：' + s.components.join('、') : '未命中'
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>漏洞差異</h2>
      <label class="pick">顯示<select v-model="change" @change="search"><option value="">全部</option><option v-for="(name, value) in vulnerabilityChanges" :key="value" :value="value">{{ name }}</option></select></label></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-if="page && !page.total" class="ds-empty">沒有符合的漏洞差異。</p>
    <article v-for="v in items" :key="v.key" class="record">
      <RouterLink :to="vulnerabilityPath(v.key)"><strong>{{ v.key }}</strong></RouterLink><span v-if="v.title && !v.title.startsWith(v.key)" class="title">{{ v.title }}</span>
      <div class="row tags">
        <SeverityBadge :score="v.score" :kev="v.kev" /><span class="ds-status" :data-tone="v.change === 'introduced' ? 'danger' : undefined">{{ vulnerabilityChanges[v.change] }}</span><RouterLink v-if="v.alert" :to="'/alerts/' + v.alert.id">告警 {{ states[v.alert.state] }}</RouterLink>
      </div>
      <div class="muted">基準 {{ side(v.from) }}<br />對象 {{ side(v.to) }}</div>
      <p v-if="v.change === 'unclear'" class="note">另一份清冊未列出這類元件、尚未比對或部分版本範圍不明，不能判定新增或修復。</p>
      <p v-else-if="v.change === 'fixed'" :class="v.running.length ? 'note' : 'muted'">{{ repairText(v, production) }}</p>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.pick { display: flex; align-items: center; gap: .6rem; }
.pick select { width: 180px; margin: 0; }
.title { margin-left: .5rem; }
.record p { margin: .3rem 0 0; }
.note { color: light-dark(#7a4d00, var(--ds-warning)); }
</style>
