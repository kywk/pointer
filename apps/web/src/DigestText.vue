<script setup lang="ts">
import { computed } from 'vue'
import { day, documentKinds, time } from './labels'
import { techCategories } from './reading'
import { providers, threats, type PublicDigest } from './digest'
import UiIcon from './UiIcon.vue'
import { t } from './i18n'

const { digest, list } = defineProps<{ digest: PublicDigest; list: string }>()
const documents = computed(() => new Map(digest.sources.map(s => [s.number, s])))
const cited = computed(() => digest.sources.filter(s => s.cited))
const others = computed(() => digest.sources.length - cited.value.length)
</script>

<template>
  <p class="text">{{ digest.summary }}</p>
  <div class="row tags">
    <span>{{ t('intelligence.threatType', { threat: digest.threat ? threats[digest.threat] : t('intelligence.unknown') }) }}</span>
    <span>{{ t('intelligence.technologies', { list: digest.technologies.map(kind => techCategories[kind]).join(t('common.separator')) || t('intelligence.unknown') }) }}</span>
  </div>
  <template v-if="digest.points.length">
    <h3>{{ list }}</h3>
    <ul>
      <li v-for="(p, i) in digest.points" :key="i"><strong v-if="p.title">{{ p.title }}</strong><p class="text">{{ p.text }}
        <RouterLink v-for="n in p.sources" :key="n" class="cite" :to="'/intelligence/' + documents.get(n)!.documentId"
          :aria-label="t('intelligence.source', { number: n, title: documents.get(n)!.title })">[{{ n }}]</RouterLink></p></li>
    </ul>
  </template>
  <h3>{{ t('intelligence.sourcesUsed') }}</h3>
  <ul class="sources">
    <li v-for="s in cited" :key="s.number">[{{ s.number }}] <RouterLink :to="'/intelligence/' + s.documentId">{{ s.title }}</RouterLink>
      <span v-if="s.withdrawn" class="ds-status" data-tone="danger">{{ t('intelligence.withdrawn') }}</span>
      <div class="muted">{{ t('intelligence.level2', { kind: documentKinds[s.kind], source: s.source, trust: s.trust, publishedAt: day(s.publishedAt) }) }} <a :href="s.url" target="_blank" rel="noopener noreferrer">{{ t('intelligence.original') }}<UiIcon name="external" :size="14" class="external" /></a></div></li>
  </ul>
  <p class="muted">{{ t('intelligence.generatedByAiOnIt', { mode: providers[digest.generator.mode], generatorName: digest.generator.name, createdAt: time(digest.createdAt) }) }}<template v-if="others">{{ t('intelligence.moreDocumentWasProvidedBut', { count: others }) }}</template></p>
</template>

<style scoped>
.text { white-space: pre-line; overflow-wrap: anywhere; max-width: 75ch; margin: .5rem 0; }
h3 { font-size: 15px; margin: 1.2rem 0 .4rem; }
ul { margin: .4rem 0; padding-left: 1.3rem; }
.sources { list-style: none; padding-left: 0; }
.sources li { margin: .5rem 0; overflow-wrap: anywhere; }
.cite { margin-left: .25rem; font-size: 12px; }
</style>
