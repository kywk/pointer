<script setup lang="ts">
import { day } from './labels'
import { states } from './alert'
import type { Digest } from './notification'
import AlertLines from './AlertLines.vue'
import SeverityBadge from './SeverityBadge.vue'
import { t } from './i18n'

const { digest, weekly } = defineProps<{ digest: Digest; weekly: boolean }>()
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('overview.thisPeriod') }}</h2>
    <dl class="figures">
      <div><dt>{{ t('overview.newAlerts') }}</dt><dd>{{ digest.opened }}</dd></div>
      <div><dt>{{ t('overview.closed') }}</dt><dd>{{ digest.closed }}</dd></div>
      <div><dt>{{ t('overview.openAtEndOfPeriod') }}</dt><dd>{{ digest.unfinished }}</dd></div>
    </dl>
    <p v-if="digest.unfinished" class="muted">{{ t('overview.open', { list: Object.entries(digest.states).map(([state, n]) => states[state] + ' ' + n).join(t('common.separator')) }) }}</p>
    <p v-else class="muted">{{ t('overview.noOpenAlertsTheRisk') }}</p>
  </section>
  <section v-if="weekly" class="ds-panel">
    <h2>{{ t('overview.trendOverThePastEight') }}</h2>
    <div class="scroll" tabindex="0" role="region" :aria-label="t('overview.trendOverThePastEight')"><table>
      <thead><tr><th>{{ t('overview.period') }}</th><th>{{ t('common.new') }}</th><th>{{ t('overview.closed2') }}</th><th>{{ t('overview.openAtEndOfPeriod') }}</th></tr></thead>
      <tbody><tr v-for="w in digest.trend" :key="w.from"><td>{{ t('overview.to', { from: day(w.from), to: day(w.to) }) }}</td><td>{{ w.opened }}</td><td>{{ w.closed }}</td><td>{{ w.unfinished }}</td></tr></tbody>
    </table></div>
  </section>
  <section v-if="weekly" class="ds-panel">
    <h2>{{ t('overview.riskAcceptancesExpiringWithin14') }}</h2>
    <p v-if="!digest.expiring.length">{{ t('overview.nothingIsAboutToExpire') }}</p>
    <AlertLines :items="digest.expiring" />
  </section>
  <section v-if="!weekly" class="ds-panel">
    <h2>{{ t('overview.newHighRiskMatches') }}</h2>
    <p v-if="!digest.fresh.length">{{ t('overview.noNewHighRiskMatches') }}</p>
    <AlertLines :items="digest.fresh" />
  </section>
  <section v-if="digest.pending.length" class="ds-panel">
    <h2>{{ t('overview.openAlerts') }}</h2>
    <p v-if="digest.unfinished > digest.pending.length" class="muted">{{ t('overview.showingTheFirst', { pending: digest.pending.length }) }}<RouterLink to="/alerts">{{ t('overview.viewAll') }}</RouterLink></p>
    <AlertLines :items="digest.pending" />
  </section>
  <section class="ds-panel">
    <h2>{{ t('overview.latestCriticalIntel') }}</h2>
    <p v-if="!digest.news.length">{{ t('overview.noNewCriticalIntelIn') }}</p>
    <article v-for="n in digest.news" :key="n.id" class="record">
      <RouterLink :to="'/vulnerabilities/' + n.key"><strong>{{ n.key }}</strong></RouterLink>{{ ' ' + n.title }}
      <div class="row tags"><SeverityBadge :score="n.score" :kev="n.kev" /></div>
    </article>
  </section>
</template>

<style scoped>
.figures { display: flex; flex-wrap: wrap; gap: 1rem 2.5rem; margin: 1rem 0; }
.figures dd { font-size: 24px; font-weight: 700; }
table { min-width: 28rem; }
</style>
