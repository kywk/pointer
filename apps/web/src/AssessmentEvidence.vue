<script setup lang="ts">
import { computed } from 'vue'
import { time } from './labels'
import { reasonText, roles, type Evidence, type Score } from './assessment'
import { spanText } from './spans'
import { severityTier } from './severity'
import UiIcon from './UiIcon.vue'

const { evidence } = defineProps<{ evidence: Evidence[]; scores: (Score & { source: string; trust: string; documentId: number })[] }>()
const documents = computed(() => evidence.filter(e => e.document))
// Several documents may repeat one original advisory, which is one piece of evidence.
const shared = computed(() => {
  const cited = new Map<string, Set<number>>()
  for (const { document } of documents.value) {
    for (const origin of document!.origins) cited.set(origin, (cited.get(origin) ?? new Set()).add(document!.id))
  }
  return [...cited].filter(([, ids]) => ids.size > 1)
})
</script>

<template>
  <section class="ds-panel">
    <h2>採用的證據</h2>
    <div v-for="(e, i) in documents" :key="i" class="record">
      <span class="ds-status">{{ roles[e.role] ?? e.role }}</span>{{ ' ' }}
      <RouterLink :to="'/intelligence/' + e.document!.id">{{ e.document!.title }}</RouterLink>
      <div v-if="e.span || e.reason">{{ [e.package, e.span && spanText(e.span), e.reason && reasonText(e.reason)].filter(Boolean).join(' · ') }}</div>
      <div v-if="e.score">CVSS {{ e.score.cvss }} <strong>{{ e.score.base.toFixed(1) }} · {{ severityTier(e.score.base).label }}</strong> <small>{{ e.score.vector }} · 評分者 {{ e.score.origin }}</small></div>
      <div class="muted">{{ e.document!.source }} · {{ e.document!.trust }} 級<template v-if="e.document!.revision"> · 修訂 #{{ e.document!.revision }} · {{ time(e.document!.modifiedAt) }}</template>
        <template v-if="!e.document!.current"> · 來源已有更新的修訂</template>
        · <a :href="e.document!.url" target="_blank" rel="noopener noreferrer">原文<UiIcon name="external" :size="14" class="external" /></a></div>
    </div>
    <p v-for="[origin, ids] in shared" :key="origin">上列 {{ ids.size }} 份情資引用同一份原始公告，只計一份證據。
      <a :href="origin" target="_blank" rel="noopener noreferrer">{{ origin }}</a></p>
    <template v-if="scores.length > 1">
      <h3>各來源評分</h3>
      <ul><li v-for="(s, i) in scores" :key="i">CVSS {{ s.cvss }} <strong>{{ s.base.toFixed(1) }} · {{ severityTier(s.base).label }}</strong>{{ ' ' }}
        <small>{{ s.source }} · {{ s.trust }} 級 · 評分者 {{ s.origin }}</small></li></ul>
    </template>
  </section>
</template>
