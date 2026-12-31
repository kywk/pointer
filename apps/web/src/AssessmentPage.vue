<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import { time } from './labels'
import { categories } from './inventory'
import { reasonText, urgencies, verdicts, type Assessment } from './assessment'
import { codeUsageFilterOptions } from './codeUsage'
import BatchReview from './BatchReview.vue'
import CodeUsageBadge from './CodeUsageBadge.vue'
import SeverityBadge from './SeverityBadge.vue'
import { t } from './i18n'

const route = useRoute()
const session = useSession()
const { page, items, busy, load, more, status } = usePaged<Assessment>('assessments')
const { form, read, apply: search, filtered } = useFilters(['q', 'verdict', 'urgency', 'codeUsage'])
const selected = shallowRef<number[]>([])
// Disputes about one vulnerability often repeat across services.
const reviewing = computed(() => session.security && route.query.verdict === 'suspected')
watch(() => route.query, () => {
  selected.value = []
  load({ ...form, reason: read('reason'), service: read('service'), sbom: read('sbom') })
}, { immediate: true })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('alerts.assessments') }}</h1></header>
  <search>
    <form class="ds-toolbar filters" @submit.prevent="search">
      <label>{{ t('alerts.vulnerabilityIdOrComponentName') }}<input v-model.trim="form.q" type="search" autocorrect="off" spellcheck="false" /></label>
      <label>{{ t('alerts.verdict') }}<select v-model="form.verdict"><option value="">{{ t('common.all') }}</option>
        <option v-for="(name, value) in verdicts" :key="value" :value="value">{{ name }}</option></select></label>
      <label>{{ t('alerts.urgency') }}<select v-model="form.urgency"><option value="">{{ t('common.all') }}</option>
        <option v-for="value in ['immediate', 'daily', 'watch']" :key="value" :value="value">{{ urgencies[value] }}</option></select></label>
      <label class="wide">{{ t('alerts.codeUsage') }}<select v-model="form.codeUsage"><option value="">{{ t('common.all') }}</option>
        <option v-for="opt in codeUsageFilterOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option></select></label>
      <button :disabled="busy">{{ t('common.filter') }}</button>
    </form>
  </search>
  <section class="ds-panel">
    <p v-if="route.query.service || route.query.sbom" class="muted">{{ t('alerts.showingOnlyTheSelected', { sbom: route.query.sbom ? t('alerts.sbom') : t('alerts.service') }) }}<RouterLink to="/assessments">{{ t('alerts.viewAll') }}</RouterLink></p>
    <ListStatus v-bind="status" unit="assessments">
      <RouterLink v-if="filtered || route.query.reason" :to="{ query: { service: route.query.service, sbom: route.query.sbom } }">{{ t('alerts.clearFilters') }}</RouterLink>
    </ListStatus>
    <p v-if="page && !page.total" class="ds-empty">{{ t('alerts.noAssessmentsMatchTheRisk') }}</p>
    <p v-if="reviewing && page?.total" class="muted">{{ t('alerts.selectAssessmentsOfTheSame') }}</p>
    <BatchReview v-if="reviewing && selected.length" :ids="selected" @saved="selected = []; load()" />
    <article v-for="a in items" :key="a.id" class="record">
      <input v-if="reviewing" v-model="selected" type="checkbox" :value="a.id" :disabled="!selected.includes(a.id) && selected.length >= 100"
        :aria-label="t('alerts.select', { key: a.vulnerability?.key, serviceName: a.service.name, buildName: a.build.name })" class="pick" />
      <RouterLink :to="'/assessments/' + a.id"><strong>{{ a.vulnerability?.key ?? t('alerts.dataGap') }} · {{ a.component ? a.component.name + ' ' + (a.component.version || t('common.noVersion')) : categories[a.category] }}</strong></RouterLink>
      <div class="row tags">
        <span class="ds-status" :data-tone="a.verdict === 'confirmed' ? 'danger' : undefined">{{ verdicts[a.verdict] }}</span>
        <SeverityBadge v-if="a.vulnerability" :score="a.score" :kev="a.kev" :urgency="a.urgency" :show-unscored="a.verdict !== 'not_affected'" />
        <CodeUsageBadge v-if="a.verdict === 'confirmed' || a.codeUsageVerdict" :verdict="a.codeUsageVerdict" compact />
        <span v-if="a.disputed" class="ds-status">{{ t('alerts.sourcesDisagree') }}</span><span v-if="a.exempt" class="ds-status">{{ t('alerts.historicalVersionNoWarnings') }}</span>
        <span>{{ t('alerts.buildVersion2', { serviceName: a.service.name, buildName: a.build.name, version: a.build.version }) }}</span><span>{{ time(a.createdAt) }}</span>
      </div>
      <p class="muted">{{ reasonText(a.reason) }}</p>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
  <p v-if="!session.security && !session.user?.memberships.length" class="muted">{{ t('alerts.joinATeamToSee') }}</p>
</template>

<style scoped>
.pick { margin-right: .6rem; }
</style>
