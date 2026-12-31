<script setup lang="ts">
import type { Overview } from './reading'
import ArticleLines from './ArticleLines.vue'
import VulnerabilityLines from './VulnerabilityLines.vue'
import { t } from './i18n'

const { news, unconfirmed } = defineProps<{ news: Overview['news']; unconfirmed: Overview['unconfirmed'] }>()
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>{{ news.kind === 'related' ? t('overview.intelOnTechnologiesYouUse') : t('overview.latestCriticalThreatIntel') }}</h2><RouterLink to="/vulnerabilities">{{ t('overview.vulnerabilities') }}</RouterLink></div>
    <p class="muted">{{ news.kind === 'related' ? t('overview.selectedByTheComponentsOf') : t('overview.vulnerabilitiesNewlyConfirmedAsCritical') }}</p>
    <p v-if="!news.vulnerabilities.length">{{ t('overview.noNewCriticalVulnerabilitiesIn') }}</p>
    <VulnerabilityLines :items="news.vulnerabilities" />
    <template v-if="news.articles.length"><h3>{{ t('overview.relatedArticles') }}</h3><ArticleLines :items="news.articles" brief /></template>
  </section>
  <section v-if="unconfirmed.total" class="ds-panel">
    <div class="ds-panel-head"><h2>{{ t('overview.unconfirmedIntel') }}</h2><RouterLink to="/news?unconfirmed=1">{{ t('overview.viewAll') }}</RouterLink></div>
    <p class="muted">{{ t('overview.onlyReportedByTheMedia') }}</p>
    <ArticleLines :items="unconfirmed.items" brief />
  </section>
</template>

<style scoped>
h3 { font-size: 15px; margin: 1.4rem 0 .5rem; }
</style>
