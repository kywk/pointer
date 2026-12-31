<script setup lang="ts">
import { computed } from 'vue'
import { day, documentKinds, time } from './labels'
import { techCategories } from './reading'
import { providers, threats, type PublicDigest } from './digest'
import UiIcon from './UiIcon.vue'

const { digest, list } = defineProps<{ digest: PublicDigest; list: string }>()
const documents = computed(() => new Map(digest.sources.map(s => [s.number, s])))
const cited = computed(() => digest.sources.filter(s => s.cited))
const others = computed(() => digest.sources.length - cited.value.length)
</script>

<template>
  <p class="text">{{ digest.summary }}</p>
  <div class="row tags">
    <span>威脅類型 {{ digest.threat ? threats[digest.threat] : '未知' }}</span>
    <span>相關技術 {{ digest.technologies.map(t => techCategories[t]).join('、') || '未知' }}</span>
  </div>
  <template v-if="digest.points.length">
    <h3>{{ list }}</h3>
    <ul>
      <li v-for="(p, i) in digest.points" :key="i"><strong v-if="p.title">{{ p.title }}</strong><p class="text">{{ p.text }}
        <RouterLink v-for="n in p.sources" :key="n" class="cite" :to="'/intelligence/' + documents.get(n)!.documentId"
          :aria-label="'來源 ' + n + '：' + documents.get(n)!.title">[{{ n }}]</RouterLink></p></li>
    </ul>
  </template>
  <h3>依據的來源</h3>
  <ul class="sources">
    <li v-for="s in cited" :key="s.number">[{{ s.number }}] <RouterLink :to="'/intelligence/' + s.documentId">{{ s.title }}</RouterLink>
      <span v-if="s.withdrawn" class="ds-status" data-tone="danger">已撤回</span>
      <div class="muted">{{ documentKinds[s.kind] }} · {{ s.source }} · {{ s.trust }} 級 · {{ day(s.publishedAt) }} <a :href="s.url" target="_blank" rel="noopener noreferrer">原文<UiIcon name="external" :size="14" class="external" /></a></div></li>
  </ul>
  <p class="muted">以上由 AI 產生（{{ providers[digest.generator.mode] }}，{{ digest.generator.name }}），{{ time(digest.createdAt) }}。內容可能有誤，請以原始來源為準。<template v-if="others">另有 {{ others }} 份資料已提供但未引用。</template></p>
</template>

<style scoped>
.text { white-space: pre-line; overflow-wrap: anywhere; max-width: 75ch; margin: .5rem 0; }
h3 { font-size: 15px; margin: 1.2rem 0 .4rem; }
ul { margin: .4rem 0; padding-left: 1.3rem; }
.sources { list-style: none; padding-left: 0; }
.sources li { margin: .5rem 0; overflow-wrap: anywhere; }
.cite { margin-left: .25rem; font-size: 12px; }
</style>
