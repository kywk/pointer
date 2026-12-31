<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRoute } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import { time } from './labels'
import { urgencies } from './assessment'
import { kinds, standings, states, type AlertItem } from './alert'
import { codeUsageFilterOptions } from './codeUsage'
import CodeUsageBadge from './CodeUsageBadge.vue'
import SeverityBadge from './SeverityBadge.vue'
import { t } from './i18n'

const route = useRoute()
const { page, items, busy, load, more, status } = usePaged<AlertItem>('alerts')
// Without a condition, only unfinished alerts show.
const { form, read, apply: search } = useFilters(
  ['q', 'state', 'urgency', 'kind', 'severity', 'codeUsage', 'mine', 'pending'], { state: 'active' })

const severityOptions = [
  { value: 'critical', get label() { return t('alerts.critical90100') } },
  { value: 'high', get label() { return t('alerts.high7089') } },
  { value: 'medium', get label() { return t('alerts.medium4069') } },
  { value: 'low', get label() { return t('alerts.low0139') } },
  { value: 'unscored', get label() { return t('common.cvssUnscored') } },
]

watch(() => route.query, () => {
  load({ ...form, state: form.state === 'all' ? '' : form.state, service: read('service') })
}, { immediate: true })
// "All states" alone hides nothing.
const filtered = computed(() =>
  ['q', 'urgency', 'kind', 'severity', 'codeUsage', 'mine', 'pending', 'service'].some(read)
  || !['', 'all'].includes(read('state')),
)
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('alerts.alertsAndTriage') }}</h1></header>
  <search>
    <form class="ds-toolbar filters" @submit.prevent="search">
      <label class="full">{{ t('alerts.vulnerabilityId') }}<input v-model.trim="form.q" type="search" autocorrect="off" spellcheck="false" /></label>
      <label class="full">{{ t('alerts.status') }}<select v-model="form.state" @change="search"><option value="active">{{ t('alerts.open') }}</option><option value="all">{{ t('common.all') }}</option>
        <option v-for="(name, value) in states" :key="value" :value="value">{{ name }}</option></select></label>
      <label>{{ t('alerts.urgency') }}<select v-model="form.urgency" @change="search"><option value="">{{ t('common.all') }}</option>
        <option v-for="value in ['immediate', 'daily', 'watch']" :key="value" :value="value">{{ urgencies[value] }}</option></select></label>
      <label>{{ t('common.type') }}<select v-model="form.kind" @change="search"><option value="">{{ t('common.all') }}</option>
        <option v-for="(name, value) in kinds" :key="value" :value="value">{{ name }}</option></select></label>
      <label class="roomy">{{ t('alerts.severity') }}<select v-model="form.severity" @change="search"><option value="">{{ t('common.all') }}</option>
        <option v-for="opt in severityOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option></select></label>
      <label class="wide">{{ t('alerts.codeUsage') }}<select v-model="form.codeUsage" @change="search"><option value="">{{ t('common.all') }}</option>
        <option v-for="opt in codeUsageFilterOptions" :key="opt.value" :value="opt.value">{{ opt.label }}</option></select></label>
      <div class="row more">
        <label class="check ds-check"><input v-model="form.mine" type="checkbox" true-value="1" false-value="" @change="search" /> {{ t('alerts.assignedToMe') }}</label>
        <label class="check ds-check"><input v-model="form.pending" type="checkbox" true-value="1" false-value="" @change="search" /> {{ t('alerts.waitingForApproval') }}</label>
        <button :disabled="busy">{{ t('common.filter') }}</button>
      </div>
    </form>
  </search>
  <section class="ds-panel">
    <p v-if="route.query.service" class="muted">{{ t('alerts.showingOnlyTheSelectedService') }}<RouterLink to="/alerts">{{ t('alerts.viewAll') }}</RouterLink></p>
    <ListStatus v-bind="status" unit="alerts">
      <RouterLink v-if="filtered" to="/alerts">{{ t('alerts.clearFilters') }}</RouterLink>
    </ListStatus>
    <template v-if="page && !page.total">
      <p v-if="filtered">{{ t('alerts.noAlertsMatchTheseFilters') }}</p>
      <p v-else>{{ t('alerts.theRiskOfServicesWithout', { read: read('state') === 'all' ? t('alerts.thereAreNoAlerts') : t('alerts.thereAreNoOpenAlerts') }) }}</p>
    </template>
    <article v-for="a in items" :key="a.id" class="record">
      <RouterLink :to="'/alerts/' + a.id"><strong><span class="mono">{{ a.vulnerability.key }}</span> · {{ a.service.name }}</strong></RouterLink>
      <div class="row tags">
        <SeverityBadge :score="a.score" :kev="a.kev" :urgency="a.urgency" :closed="Boolean(a.closedAt)" />
        <CodeUsageBadge :verdict="a.codeUsageVerdict" compact />
        <span class="ds-status">{{ states[a.state] }}</span>
        <span v-if="a.pending" class="ds-status">{{ t('alerts.riskAcceptanceWaitingForApproval') }}</span>
        <span v-if="standings[a.standing] && !a.closedAt" class="ds-status">{{ standings[a.standing] }}</span>
        <span>{{ a.environment ? t('alerts.production2', { environmentName: a.environment.name }) : t('common.buildWarning') }}</span>
        <span>{{ t('alerts.version', { list: a.versions.map(v => v.version).join(t('common.separator')) }) }}</span>
        <span>{{ a.assignee ? t('common.owner', { assigneeName: a.assignee.name }) : t('common.noOwner') }}</span><span>{{ time(a.openedAt) }}</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>

<style scoped>
.more { flex: 0 0 100%; }
@media (max-width: 640px) {
  .filters { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .filters .full, .more { grid-column: 1 / -1; }
  .filters label:not(.check) { max-width: none; }
  .ds-toolbar.filters button { width: 100%; }
}
@media (max-width: 480px) {
  .filters :is(.wide, .roomy) { grid-column: 1 / -1; }
}
</style>
