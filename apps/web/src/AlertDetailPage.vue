<script setup lang="ts">
import { computed, onServerPrefetch, shallowRef, useTemplateRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { kinds, standings, states, type AlertDetail } from './alert'
import AlertActions from './AlertActions.vue'
import AlertRemediations from './AlertRemediations.vue'
import AlertHistory from './AlertHistory.vue'
import AlertVersions from './AlertVersions.vue'
import CodeUsageBadge from './CodeUsageBadge.vue'
import CodeUsagePanel from './CodeUsagePanel.vue'
import DetailTabs from './DetailTabs.vue'
import ExportMenu from './ExportMenu.vue'
import ReportExportButtons from './ReportExportButtons.vue'
import RiskAcceptance from './RiskAcceptance.vue'
import SeverityBadge from './SeverityBadge.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import VexExportButtons from './VexExportButtons.vue'
import VulnerableSurfaceSection from './VulnerableSurfaceSection.vue'
import RichText from './RichText'
import { t } from './i18n'

const route = useRoute()
const session = useSession()
const { run, busy, error } = useTask()
const item = shallowRef<AlertDetail>()
const history = useTemplateRef('history')
const parts = [
  { id: 'versions', get name() { return t('alerts.versionsAndDeployments') }, get title() { return t('alerts.impactOnVersionsAndDeployments') }, icon: 'server' },
  { id: 'code', get name() { return t('alerts.codeUsage') }, get title() { return t('alerts.affectedFunctionalityAndCodeUsage') }, icon: 'code' },
  { id: 'work', get name() { return t('alerts.actionsAndHistory') }, get title() { return t('alerts.actionsAndHistory') }, icon: 'checklist' },
] as const
const headerReviewed = computed(() => {
  const alert = item.value
  if (!alert) return false
  const usages = alert.versions.map(v => v.codeUsage).filter((cu): cu is NonNullable<typeof cu> => Boolean(cu))
  if (alert.codeUsageVerdict === 'not_used') {
    const notUsed = usages.filter(cu => cu.verdict === 'not_used')
    return notUsed.length > 0 && notUsed.every(cu => Boolean(cu.reviewedBy || cu.reviewedAt))
  }
  if (alert.codeUsageVerdict === 'used') {
    return usages.some(cu => cu.verdict === 'used' && Boolean(cu.reviewedBy || cu.reviewedAt))
  }
  return false
})
async function load() {
  item.value = await session.api('alerts/' + route.params.id)
}
let initialLoad: Promise<unknown> | undefined
watch(() => route.params.id, () => { item.value = undefined; initialLoad = run(load) }, { immediate: true })
onServerPrefetch(() => initialLoad)
function changed() {
  run(load)
  history.value?.load()
}
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="busy && !item" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <article v-if="item" :key="item.id">
    <header class="ds-head">
      <h1 class="ds-title"><span class="mono">{{ item.vulnerability.key }}</span> · {{ item.service.name }}</h1>
      <div class="ds-actions">
        <ExportMenu>
          <ReportExportButtons
            :base-path="'alerts/' + item.id + '/report'"
            :filename-prefix="'pointer-alert-' + item.id + '-' + item.vulnerability.key + '-report'"
          />
          <VexExportButtons :service-id="item.service.id" />
        </ExportMenu>
      </div>
      <div class="row tags">
        <SeverityBadge :score="item.score" :kev="item.kev" :urgency="item.urgency" :closed="Boolean(item.closedAt)" />
        <CodeUsageBadge :verdict="item.codeUsageVerdict" :reviewed="headerReviewed" />
        <span class="ds-status">{{ states[item.state] }}</span>
        <span>{{ kinds[item.kind] }}{{ item.environment ? ' ' + item.environment.name : '' }}</span>
        <span>{{ t('alerts.found', { openedAt: time(item.openedAt) }) }}</span><span v-if="item.closedAt">{{ t('alerts.ended', { closedAt: time(item.closedAt) }) }}</span>
        <span>{{ item.assignee ? t('common.owner', { assigneeName: item.assignee.name }) : t('common.noOwner') }}</span>
      </div>
    </header>
    <p v-if="standings[item.standing] && !item.closedAt" role="status" class="warning">{{ t('alerts.standing', { standing: standings[item.standing] }) }}</p>
    <p v-if="item.acceptedUntil" role="status">{{ t('alerts.riskAcceptedUntilTheVulnerability', { acceptedUntil: time(item.acceptedUntil) }) }}</p>
    <p v-if="item.requests.some(r => !r.decision)" role="status" class="warning">{{ t('alerts.aRiskAcceptanceRequestIs') }}</p>
    <p v-if="item.conflicts.length" role="status" class="warning">{{ t('alerts.deploymentDataConflictsSeeVersions') }}</p>
    <p v-if="item.predecessor"><RichText :text="t('alerts.continuesWhichEnded', { closedAt: time(item.predecessor.closedAt) })"><template #alert><RouterLink :to="'/alerts/' + item.predecessor.id">{{ t('alerts.alert', { id: item.predecessor.id }) }}</RouterLink></template></RichText></p>
    <p v-if="item.successor"><RichText :text="t('alerts.trackedFurtherBy')"><template #alert><RouterLink :to="'/alerts/' + item.successor.id">{{ t('alerts.alert', { id: item.successor.id }) }}</RouterLink></template></RichText></p>

    <DetailTabs :label="t('alerts.alertDetails')" :tabs="parts">
      <template #versions><AlertVersions :alert="item" /></template>
      <template #code>
        <VulnerableSurfaceSection :vulnerability-key="item.vulnerability.key" />
        <section class="ds-panel" aria-labelledby="alert-code-usage-title">
          <h3 id="alert-code-usage-title">{{ t('alerts.codeUsageAnalysisByBuild') }}</h3>
          <template v-for="v in item.versions" :key="v.id">
            <CodeUsagePanel
              v-if="v.assessment"
              :assessment-id="v.assessment.id"
              :verdict="v.assessment.verdict"
              :can-work="item.canWork"
              :alert-closed="Boolean(item.closedAt)"
              :source="v.source"
              :code-usage="v.codeUsage"
              :component-label="t('alerts.versionBuild', { component: v.assessment.component, version: v.version, build: v.name })"
              @changed="changed"
            />
            <article v-else class="record">
              <p class="muted">{{ t('alerts.versionBuildNotLinkedTo', { version: v.version, build: v.name }) }}</p>
            </article>
          </template>
        </section>
      </template>
      <template #work>
        <AlertActions :alert="item" @changed="changed" />
        <RiskAcceptance :alert="item" @changed="changed" />
        <AlertRemediations v-if="item.kind === 'production'" :key="item.version" :alert-id="item.id" :service-id="item.service.id" />
        <AlertHistory ref="history" :alert-id="item.id" />
      </template>
    </DetailTabs>
  </article>
</template>
