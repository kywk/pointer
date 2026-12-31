<script setup lang="ts">
import { reasonText, verdicts } from './assessment'
import { conflictText } from './deployment'
import { blockerText, versionStates, type AlertDetail } from './alert'
import { time } from './labels'
import { t } from './i18n'

const { alert } = defineProps<{ alert: AlertDetail }>()
</script>

<template>
  <section class="ds-panel" aria-labelledby="alert-versions-title">
    <div class="ds-panel-head">
      <h3 id="alert-versions-title">{{ t('alerts.affectedVersionsAndDeploymentSnapshots') }}</h3>
      <div class="row">
        <RouterLink v-if="alert.environment" :to="'/services/' + alert.service.id + '/deployments'">{{ t('alerts.deploymentStatus') }}</RouterLink>
        <RouterLink :to="'/vulnerabilities/' + alert.vulnerability.key">{{ t('alerts.vulnerabilityDetails') }}</RouterLink>
      </div>
    </div>
    <article v-for="v in alert.versions" :key="v.id" class="record">
      <div class="row spread">
        <strong>{{ t('alerts.versionBuild2', { version: v.version, build: v.name }) }}</strong>
        <strong v-if="alert.environment && v.status">{{ v.count === null ? t('alerts.countNotReported') : t('alerts.instance', { count: v.count }) }}</strong>
      </div>
      <div class="row tags">
        <span class="ds-status" :data-tone="v.state === 'affected' && !alert.closedAt ? 'danger' : undefined">{{ versionStates[v.state] }}</span>
        <span v-if="v.assessment?.reason === 'unlisted_version'" class="ds-status" data-tone="warning">{{ t('common.versionRangeUnclearUnknown') }}</span>
        <span v-if="v.status === 'removal_reported'" class="ds-status">{{ t('alerts.reportedAsRemovedWaitingFor') }}</span>
        <span>{{ t('alerts.since', { changedAt: time(v.changedAt) }) }}</span>
        <RouterLink v-if="v.sbomId" :to="'/sboms/' + v.sbomId" :aria-label="t('alerts.sbomOfBuild', { build: v.name })">{{ t('alerts.sbom') }}</RouterLink>
      </div>
      <p v-if="v.assessment">
        <RouterLink :to="'/assessments/' + v.assessment.id">{{ v.assessment.component }}</RouterLink>
        <span class="muted">{{ t('alerts.verdictReasonText', { verdict: verdicts[v.assessment.verdict], reasonText: reasonText(v.assessment.reason) }) }}</span>
      </p>
      <p v-else class="muted">{{ t('alerts.thisBuildHasNoMatching') }}</p>
    </article>
    <p v-if="!alert.environment && !alert.closedAt" class="muted">{{ t('alerts.thisBuildHasNoProduction') }}</p>
    <template v-if="!alert.closedAt">
      <h4>{{ t('alerts.requirementsToCloseAsFixed') }}</h4>
      <ul v-if="alert.blockers.length">
        <li v-for="b in alert.blockers" :key="b.code">{{ blockerText(b, alert.kind) }}</li>
        <li v-for="c in alert.conflicts" :key="c.code">{{ conflictText(c) }}</li>
      </ul>
      <p v-else-if="alert.versions.some(v => v.state === 'exited')">{{ t('alerts.theEvidenceIsCompleteSubmit') }}</p>
      <p v-else>{{ t('alerts.allVersionsHaveBeenExcluded') }}</p>
    </template>
  </section>
</template>

<style scoped>
h3 { font-size: 15px; margin: 0; }
h4 { font-size: 14px; margin: 1.2rem 0 .3rem; }
ul { margin: 0; padding-left: 1.3rem; }
.record p { margin: .4rem 0 0; }
</style>
