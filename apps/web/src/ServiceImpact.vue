<script setup lang="ts">
import { computed } from 'vue'
import { states } from './alert'
import { reasonText, verdicts } from './assessment'
import { stateNames } from './deployment'
import { time } from './labels'
import { categories } from './inventory'
import { buildText, deployedText, pathText, runningText, versionVerdicts, type Impact } from './exposure'
import { t } from './i18n'

const { impact } = defineProps<{ impact: Impact }>()
const production = computed(() => impact.environments.filter(e => e.production))
const others = computed(() => impact.environments.filter(e => !e.production))
const version = (v: Impact['environments'][number]['versions'][number]) => v.version ? buildText({ name: v.build, version: v.version }) : t('intelligence.build', { build: v.build })
const versionVerdictText = (v: Impact['environments'][number]['versions'][number]) =>
  v.verdict === 'unknown' && v.reason === 'not_compared'
    ? t('intelligence.matchingNotFinishedRiskUnknown')
    : versionVerdicts[v.verdict]
</script>

<template>
  <article class="record">
    <h4><RouterLink :to="'/services/' + impact.service.id">{{ impact.service.name }}</RouterLink></h4>
    <div class="row tags"><span>{{ t('intelligence.project', { projectName: impact.project.name }) }}</span><span>{{ impact.team ? t('intelligence.owningTeam', { teamName: impact.team.name }) : t('intelligence.noOwningTeam') }}</span></div>
    <ul v-if="impact.alerts.length">
      <li v-for="a in impact.alerts" :key="a.id"><RouterLink :to="'/alerts/' + a.id">{{ t('intelligence.alert', { state: states[a.state] }) }}</RouterLink>
        <span class="muted fact">{{ a.environment ?? t('common.buildWarning') }} · {{ a.assignee ? t('common.owner', { assigneeName: a.assignee.name }) : t('common.noOwner') }}{{ a.closedAt ? t('intelligence.closed', { closedAt: time(a.closedAt) }) : '' }}</span></li>
    </ul>
    <p v-if="!production.length" class="muted">{{ t('intelligence.noProductionDeploymentRecordsYet') }}</p>
    <div v-for="e in [...production, ...others]" :key="e.id" class="place">
      <strong>{{ e.name }}</strong> <span class="muted">{{ stateNames[e.state] }}{{ e.completeAt ? ' ' + time(e.completeAt) : '' }}</span>
      <ul>
        <li v-for="v in e.versions" :key="v.build">
          {{ version(v) }}
          <span class="ds-status" :data-tone="v.verdict === 'unknown' ? 'warning' : v.verdict === 'confirmed' ? 'danger' : undefined">{{ versionVerdictText(v) }}</span>
          <span v-if="v.reason === 'unlisted_version'" class="muted">{{ t('intelligence.outsideTheAdvisoryRangeDo') }}</span>
          <span class="muted">{{ deployedText(v) }}</span>
        </li>
      </ul>
      <p v-if="!e.versions.length" class="muted">{{ t('intelligence.noRunningVersions') }}</p>
    </div>
    <details v-if="impact.hits.length" :open="impact.hits.length <= 3">
      <summary>{{ t('intelligence.affectedComponentsAndHowThey', { total: impact.total }) }}</summary>
      <ul><li v-for="h in impact.hits" :key="h.assessmentId">
        <RouterLink :to="'/assessments/' + h.assessmentId">{{ h.component.name }} {{ h.component.version || t('common.noVersion') }}</RouterLink>
        <div class="row tags">
          <span class="ds-status" :data-tone="h.reason === 'unlisted_version' ? 'warning' : h.verdict === 'confirmed' ? 'danger' : undefined">{{ verdicts[h.verdict] }}</span>
          <span v-if="h.reason === 'unlisted_version'" class="ds-status" data-tone="warning">{{ t('common.versionRangeUnclearUnknown') }}</span>
          <span>{{ categories[h.component.category] }}</span>
          <RouterLink :to="'/sboms/' + h.sbomId">{{ buildText(h.build) }}</RouterLink>
          <span>{{ h.exempt ? t('intelligence.historicalBuildConfirmedAsRetired') : h.running.map(runningText).join(t('common.separator')) || t('intelligence.noDeploymentRecordShowsIt') }}</span>
          <RouterLink :to="'/components/' + h.component.softwareId">{{ t('intelligence.otherLocations') }}</RouterLink>
        </div>
        <div>{{ h.path ? pathText(h.path, h.component) : t('intelligence.dependencyDataIsIncompleteThe') }}<small v-if="h.parents > 1">{{ t('intelligence.introducedByPackage', { parents: h.parents }) }}</small></div>
        <div class="muted">{{ reasonText(h.reason) }}</div>
      </li></ul>
      <p v-if="impact.total > impact.hits.length" class="muted">{{ t('intelligence.showingOf', { hits: impact.hits.length, total: impact.total }) }}</p>
    </details>
  </article>
</template>

<style scoped>
h4 { font-size: 15px; margin: 0; }
ul { margin: .4rem 0; padding-left: 1.2rem; }
li { margin: .4rem 0; overflow-wrap: anywhere; }
.place, details { margin-top: .6rem; }
summary { cursor: pointer; color: var(--accent); }
small, .fact { margin-left: .5rem; }
.record > p, .place p { margin: .5rem 0 0; }
</style>
