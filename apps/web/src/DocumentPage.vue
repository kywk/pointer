<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { day, documentKinds, time } from './labels'
import { spanText, type Span } from './spans'
import { vulnerabilityPath } from './reading'
import { severityTier } from './severity'
import AiDigest from './AiDigest.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import UiIcon from './UiIcon.vue'

type Score = { base: number; cvss: string; vector: string; origin: string; package: string | null }
type Detail = {
  id: number; kind: string; externalId: string; title: string; body: string; url: string; publishedAt: string | null
  modifiedAt: string | null; withdrawn: boolean; origins: string[]; source: { name: string; trust: string }
  vulnerabilities: { id: number; key: string; aliases: string[] }[]
  affected: { package: string; release: string; otherwise: string; conditional: boolean; spans: Span[] }[]
  revisions: { id: number; digest: string; modifiedAt: string | null; fetchedAt: string; withdrawn: boolean; current: boolean; scores: Score[] }[]
  related: { id: number; title: string; kind: string; source: string; trust: string; sameOrigin: boolean }[]
}
const route = useRoute()
const session = useSession()
const { run, error } = useTask()
const item = shallowRef<Detail>()
const repeats = computed(() => item.value?.related.filter(r => r.sameOrigin) ?? [])
const others = computed(() => item.value?.related.filter(r => !r.sameOrigin) ?? [])
watch(() => route.params.id, id => run(async () => {
  item.value = undefined
  item.value = await session.api('documents/' + id)
}), { immediate: true })
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!item" class="ds-panel"><SkeletonBlock :rows="8" /></section>
  <article v-if="item">
    <header class="ds-head"><h1 class="ds-title">{{ item.title }}</h1>
      <div class="row tags">
        <span class="ds-status">{{ documentKinds[item.kind] }}</span><span v-if="item.withdrawn" class="ds-status">已撤回</span>
        <span>{{ item.source.name }} · {{ item.source.trust }} 級</span>
        <span>發布 {{ day(item.publishedAt) }}</span><span>修訂 {{ time(item.modifiedAt) }}</span>
        <a :href="item.url" target="_blank" rel="noopener noreferrer">開啟原文<UiIcon name="external" :size="14" class="external" /></a>
      </div>
    </header>
    <AiDigest v-if="item.kind === 'article'" :subject="'articles/' + item.id" />
    <section class="ds-panel">
      <h2 v-if="item.kind === 'article'">原文</h2>
      <p class="body">{{ item.body || '沒有保存內文。來源未提供，或已超過保存期限。請開啟原文。' }}</p>
      <p v-if="item.vulnerabilities.length">相關漏洞
        <RouterLink v-for="v in item.vulnerabilities" :key="v.id" class="inline" :to="vulnerabilityPath(v.key)"
          :title="v.aliases.join('、')">{{ v.key }}</RouterLink>
      </p>
    </section>
    <section v-if="item.affected.length" class="ds-panel">
      <h2>公告所列範圍</h2>
      <div class="scroll" tabindex="0" role="region" aria-label="公告所列範圍">
        <table><thead><tr><th>套件或產品</th><th>發行版</th><th>版本範圍</th><th>其他版本</th></tr></thead>
          <tbody><tr v-for="(a, i) in item.affected" :key="i">
            <td>{{ a.package }}<small v-if="a.conditional">（另有平台條件）</small></td><td>{{ a.release || '不限' }}</td>
            <td><div v-for="(s, n) in a.spans.slice(0, 12)" :key="n">{{ spanText(s) }}</div><small v-if="a.spans.length > 12">另有 {{ a.spans.length - 12 }} 段</small></td>
            <td>{{ { affected: '受影響', unaffected: '不受影響', unknown: '版本範圍不明（未知）' }[a.otherwise] }}</td>
          </tr></tbody></table>
      </div>
    </section>
    <section class="ds-panel">
      <h2>修訂與評分紀錄</h2>
      <div v-for="r in item.revisions" :key="r.id" class="record">
        <strong>修訂 #{{ r.id }}</strong> <span v-if="r.current" class="ds-status">目前有效</span> <span v-if="r.withdrawn" class="ds-status">撤回</span>
        <div class="muted">來源修訂 {{ time(r.modifiedAt) }} · 取得 {{ time(r.fetchedAt) }} · 摘要值 <code>{{ r.digest.slice(0, 12) }}</code></div>
        <div v-for="(s, i) in r.scores" :key="i">CVSS {{ s.cvss }} <strong>{{ s.base.toFixed(1) }} · {{ severityTier(s.base).label }}</strong> <small>{{ s.vector }} · 評分者 {{ s.origin }}</small></div>
      </div>
    </section>
    <section v-if="item.origins.length || item.related.length" class="ds-panel">
      <h2>證據來源</h2>
      <p v-if="item.origins.length">引用的原始公告</p>
      <ul><li v-for="o in item.origins" :key="o"><a :href="o" target="_blank" rel="noopener noreferrer">{{ o }}</a></li></ul>
      <template v-if="repeats.length"><p>與本文屬同一份原始證據，只計一次</p>
        <ul><li v-for="r in repeats" :key="r.id"><RouterLink :to="'/intelligence/' + r.id">{{ r.title }}</RouterLink> <small>{{ r.source }} · {{ r.trust }} 級</small></li></ul></template>
      <template v-if="others.length"><p>同一漏洞的其他情資</p>
        <ul><li v-for="r in others" :key="r.id"><RouterLink :to="'/intelligence/' + r.id">{{ r.title }}</RouterLink> <small>{{ r.source }} · {{ r.trust }} 級</small></li></ul></template>
    </section>
  </article>
</template>

<style scoped>
.body { white-space: pre-line; overflow-wrap: anywhere; max-width: 75ch; }
</style>
