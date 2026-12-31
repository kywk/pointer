<script setup lang="ts">
import { computed } from 'vue'
import { time } from './labels'
import type { Overview } from './reading'
import { t } from './i18n'
import { issueText } from './serverText'

const { health, inventory, sources } = defineProps<{
  health: Overview['health']
  inventory: Overview['inventory']
  sources: Overview['sources']
}>()

const agentLabels: Record<Overview['health']['agentMode'], string> = {
  get off() { return t('overview.disabled') },
  webhook: 'Webhook',
  corgi: 'Corgi',
}

const abnormal = computed(
  () => health.status !== 'healthy' || health.issues.length > 0 || inventory.comparison !== 'done' || sources.overdue.length > 0 || sources.failing > 0,
)

const sourceSummary = computed(() => {
  if (sources.offline && !sources.enabled) {
    return t('overview.intelSourcesHealthyUpdatedBy', { offline: sources.offline, imported: time(sources.imported) })
  }
  if (sources.offline && sources.enabled) {
    return t('overview.intelSourcesHealthyEnabledUpdated', { enabled: sources.enabled, offline: sources.offline, latest: time(sources.latest) })
  }
  return t('overview.intelSourcesHealthyEnabledLast', { enabled: sources.enabled, latest: time(sources.latest) })
})
</script>

<template>
  <div v-if="!abnormal" role="status" class="health-bar healthy">
    <div class="row spread">
      <p class="health-summary">
        <span class="ds-status" data-tone="success">{{ t('overview.systemHealthy') }}</span>
        <span>{{ sourceSummary }}</span>
        <span>{{ t('overview.sbomMatchingCompleteService', { services: inventory.services }) }}</span>
        <span>{{ t('overview.analysisAgent', { agentMode: agentLabels[health.agentMode] }) }}</span>
      </p>
      <div class="row health-links">
        <RouterLink to="/sources">{{ t('overview.intelSources') }}</RouterLink>
        <RouterLink to="/services">{{ t('overview.sboms') }}</RouterLink>
      </div>
    </div>
  </div>

  <div v-else role="status" class="warning health-banner" :class="{ critical: health.status === 'critical' }">
    <p v-if="inventory.comparison === 'missing'">
      <strong>{{ t('overview.theCompanyRiskHasNot') }}</strong>{{ t('overview.theServicesYouCanView') }}
      <RouterLink v-if="inventory.services" to="/services">{{ t('overview.importSbom') }}</RouterLink>
    </p>
    <p v-else-if="inventory.comparison === 'failed'">
      <strong>{{ t('overview.riskMatchingFailed') }}</strong>{{ t('overview.currentAssessmentsMayBeIncomplete') }}
    </p>
    <p v-else-if="inventory.comparison === 'pending'">
      <strong>{{ t('overview.sbomsAreBeingMatched') }}</strong>{{ t('overview.theRiskOfSomeServices') }}
    </p>
    <p v-else>
      <strong>{{ t('overview.systemHealthNeedsAttention') }}</strong>{{ t('overview.theseIssuesMayAffectHow') }}
    </p>

    <ul v-if="health.issues.length" class="issue-list">
      <li v-for="(issue, idx) in health.issues" :key="issue.kind + '-' + idx">
        <span class="ds-status" :data-tone="issue.severity === 'critical' ? 'danger' : 'warning'">
          {{ issue.severity === 'critical' ? t('overview.critical') : t('overview.warning') }}
        </span>
        <span>{{ issueText(issue, { health, inventory, sources }) }}</span>
        <RouterLink :to="issue.target">{{ t('overview.review') }}</RouterLink>
      </li>
    </ul>

    <ul v-if="sources.overdue.length" class="overdue-list">
      <li v-for="s in sources.overdue" :key="s.id">
        {{ t('overview.lastSucceeded', { name: s.name, lastSuccess: time(s.lastSuccess) }) }}<template v-if="s.failures">{{ t('overview.failureInARow', { failures: s.failures }) }}</template>
      </li>
    </ul>

    <p v-if="sources.offline" class="offline-note">
      {{ t('overview.sourceIsUpdatedByOffline', { offline: sources.offline, imported: time(sources.imported) }) }}
    </p>
  </div>
</template>

<style scoped>
.health-bar {
  margin: 0 0 16px;
  color: var(--color-text-secondary);
  font-size: 13px;
}

.health-summary {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px 16px;
  margin: 0;
}

.health-links {
  gap: 12px;
  flex-shrink: 0;
}

.health-banner {
  margin: 0 0 16px;
}

.health-banner.critical {
  color: light-dark(#7d2014, var(--ds-danger));
  background: light-dark(#fce8e6, var(--ds-danger-soft));
  border-color: light-dark(#e3a8a0, color-mix(in srgb, var(--ds-danger) 45%, transparent));
}

.health-banner p {
  margin: 0;
}

.health-banner .offline-note {
  margin-top: 8px;
}

.issue-list,
.overdue-list {
  margin: 8px 0 0;
  padding-left: 18px;
  display: grid;
  gap: 6px;
}

.issue-list li {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

</style>
