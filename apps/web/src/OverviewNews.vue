<script setup lang="ts">
import type { Overview } from './reading'
import ArticleLines from './ArticleLines.vue'
import VulnerabilityLines from './VulnerabilityLines.vue'

const { news, unconfirmed } = defineProps<{ news: Overview['news']; unconfirmed: Overview['unconfirmed'] }>()
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>{{ news.kind === 'related' ? '與所用技術相關的情資' : '最新嚴重威脅情資' }}</h2><RouterLink to="/vulnerabilities">漏洞資料庫</RouterLink></div>
    <p class="muted">{{ news.kind === 'related' ? '依你可查看的服務所用元件挑選。' : '近 7 天新確認為嚴重或已遭利用的漏洞。' }}</p>
    <p v-if="!news.vulnerabilities.length">近 7 天沒有新的嚴重漏洞。</p>
    <VulnerabilityLines :items="news.vulnerabilities" />
    <template v-if="news.articles.length"><h3>相關報導</h3><ArticleLines :items="news.articles" brief /></template>
  </section>
  <section v-if="unconfirmed.total" class="ds-panel">
    <div class="ds-panel-head"><h2>待確認情資</h2><RouterLink to="/news?unconfirmed=1">查看全部</RouterLink></div>
    <p class="muted">只有媒體報導，尚無審核過的來源佐證。不會據此判定公司服務受影響。</p>
    <ArticleLines :items="unconfirmed.items" brief />
  </section>
</template>

<style scoped>
h3 { font-size: 15px; margin: 1.4rem 0 .5rem; }
</style>
