<script setup lang="ts">
import { computed } from 'vue'
import { time } from './labels'
import { reasonText, roles, type Evidence, type Score } from './assessment'
import { spanText } from './spans'
import { severityTier } from './severity'
import UiIcon from './UiIcon.vue'
import { t } from './i18n'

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
    <h2>{{ t('alerts.evidenceUsed') }}</h2>
    <div v-for="(e, i) in documents" :key="i" class="record">
      <span class="ds-status">{{ roles[e.role] ?? e.role }}</span>{{ ' ' }}
      <RouterLink :to="'/intelligence/' + e.document!.id">{{ e.document!.title }}</RouterLink>
      <div v-if="e.span || e.reason">{{ [e.package, e.span && spanText(e.span), e.reason && reasonText(e.reason)].filter(Boolean).join(' · ') }}</div>
      <div v-if="e.score">CVSS {{ e.score.cvss }} <strong>{{ e.score.base.toFixed(1) }} · {{ severityTier(e.score.base).label }}</strong> <small>{{ t('alerts.scoredBy', { vector: e.score.vector, origin: e.score.origin }) }}</small></div>
      <div class="muted">{{ t('alerts.level', { source: e.document!.source, trust: e.document!.trust }) }}<template v-if="e.document!.revision">{{ t('alerts.revision', { revision: e.document!.revision, modifiedAt: time(e.document!.modifiedAt) }) }}</template>
        <template v-if="!e.document!.current">{{ t('alerts.theSourceHasANewer') }}</template>
        · <a :href="e.document!.url" target="_blank" rel="noopener noreferrer">{{ t('alerts.original') }}<UiIcon name="external" :size="14" class="external" /></a></div>
    </div>
    <p v-for="[origin, ids] in shared" :key="origin">{{ t('alerts.theDocumentsAboveCiteThe', { size: ids.size }) }}
      <a :href="origin" target="_blank" rel="noopener noreferrer">{{ origin }}</a></p>
    <template v-if="scores.length > 1">
      <h3>{{ t('alerts.scoresBySource') }}</h3>
      <ul><li v-for="(s, i) in scores" :key="i">CVSS {{ s.cvss }} <strong>{{ s.base.toFixed(1) }} · {{ severityTier(s.base).label }}</strong>{{ ' ' }}
        <small>{{ t('alerts.levelScoredBy', { source: s.source, trust: s.trust, origin: s.origin }) }}</small></li></ul>
    </template>
  </section>
</template>
