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
import { t } from './i18n'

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
        <span class="ds-status">{{ documentKinds[item.kind] }}</span><span v-if="item.withdrawn" class="ds-status">{{ t('intelligence.withdrawn') }}</span>
        <span>{{ t('intelligence.level', { sourceName: item.source.name, trust: item.source.trust }) }}</span>
        <span>{{ t('intelligence.published', { publishedAt: day(item.publishedAt) }) }}</span><span>{{ t('intelligence.revised', { modifiedAt: time(item.modifiedAt) }) }}</span>
        <a :href="item.url" target="_blank" rel="noopener noreferrer">{{ t('intelligence.openOriginal') }}<UiIcon name="external" :size="14" class="external" /></a>
      </div>
    </header>
    <AiDigest v-if="item.kind === 'article'" :subject="'articles/' + item.id" />
    <section class="ds-panel">
      <h2 v-if="item.kind === 'article'">{{ t('intelligence.original') }}</h2>
      <p class="body">{{ item.body || t('intelligence.theFullTextIsNot') }}</p>
      <p v-if="item.vulnerabilities.length">{{ t('intelligence.relatedVulnerabilities') }}
        <RouterLink v-for="v in item.vulnerabilities" :key="v.id" class="inline" :to="vulnerabilityPath(v.key)"
          :title="v.aliases.join(t('common.separator'))">{{ v.key }}</RouterLink>
      </p>
    </section>
    <section v-if="item.affected.length" class="ds-panel">
      <h2>{{ t('intelligence.rangeInTheAdvisory') }}</h2>
      <div class="scroll" tabindex="0" role="region" :aria-label="t('intelligence.rangeInTheAdvisory')">
        <table><thead><tr><th>{{ t('intelligence.packageOrProduct') }}</th><th>{{ t('intelligence.release2') }}</th><th>{{ t('intelligence.versionRange') }}</th><th>{{ t('intelligence.otherVersions') }}</th></tr></thead>
          <tbody><tr v-for="(a, i) in item.affected" :key="i">
            <td>{{ a.package }}<small v-if="a.conditional">{{ t('intelligence.platformConditionsAlsoApply') }}</small></td><td>{{ a.release || t('intelligence.any') }}</td>
            <td><div v-for="(s, n) in a.spans.slice(0, 12)" :key="n">{{ spanText(s) }}</div><small v-if="a.spans.length > 12">{{ t('intelligence.moreRange', { count: a.spans.length - 12 }) }}</small></td>
            <td>{{ { affected: t('common.affected'), unaffected: t('intelligence.notAffected'), unknown: t('common.versionRangeUnclearUnknown') }[a.otherwise] }}</td>
          </tr></tbody></table>
      </div>
    </section>
    <section class="ds-panel">
      <h2>{{ t('intelligence.revisionsAndScores') }}</h2>
      <div v-for="r in item.revisions" :key="r.id" class="record">
        <strong>{{ t('intelligence.revision', { id: r.id }) }}</strong> <span v-if="r.current" class="ds-status">{{ t('intelligence.current') }}</span> <span v-if="r.withdrawn" class="ds-status">{{ t('intelligence.withdrawn2') }}</span>
        <div class="muted">{{ t('intelligence.sourceRevisedFetchedDigest', { modifiedAt: time(r.modifiedAt), fetchedAt: time(r.fetchedAt) }) }} <code>{{ r.digest.slice(0, 12) }}</code></div>
        <div v-for="(s, i) in r.scores" :key="i">CVSS {{ s.cvss }} <strong>{{ s.base.toFixed(1) }} · {{ severityTier(s.base).label }}</strong> <small>{{ t('intelligence.scoredBy', { vector: s.vector, origin: s.origin }) }}</small></div>
      </div>
    </section>
    <section v-if="item.origins.length || item.related.length" class="ds-panel">
      <h2>{{ t('intelligence.evidenceSources') }}</h2>
      <p v-if="item.origins.length">{{ t('intelligence.originalAdvisoryCited') }}</p>
      <ul><li v-for="o in item.origins" :key="o"><a :href="o" target="_blank" rel="noopener noreferrer">{{ o }}</a></li></ul>
      <template v-if="repeats.length"><p>{{ t('intelligence.sameOriginalEvidenceAsThis') }}</p>
        <ul><li v-for="r in repeats" :key="r.id"><RouterLink :to="'/intelligence/' + r.id">{{ r.title }}</RouterLink> <small>{{ t('intelligence.level3', { source: r.source, trust: r.trust }) }}</small></li></ul></template>
      <template v-if="others.length"><p>{{ t('intelligence.otherIntelOnTheSame') }}</p>
        <ul><li v-for="r in others" :key="r.id"><RouterLink :to="'/intelligence/' + r.id">{{ r.title }}</RouterLink> <small>{{ t('intelligence.level3', { source: r.source, trust: r.trust }) }}</small></li></ul></template>
    </section>
  </article>
</template>

<style scoped>
.body { white-space: pre-line; overflow-wrap: anywhere; max-width: 75ch; }
</style>
