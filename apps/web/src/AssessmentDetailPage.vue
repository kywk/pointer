<script setup lang="ts">
import { computed, onServerPrefetch, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { categories } from './inventory'
import { closedReasons, reasonText, urgencies, verdicts, type AssessmentDetail } from './assessment'
import { severityTier } from './severity'
import AssessmentEvidence from './AssessmentEvidence.vue'
import AssessmentReview from './AssessmentReview.vue'
import CodeUsageBadge from './CodeUsageBadge.vue'
import CodeUsagePanel from './CodeUsagePanel.vue'
import DependencyPaths from './DependencyPaths.vue'
import SeverityBadge from './SeverityBadge.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

const route = useRoute()
const router = useRouter()
const session = useSession()
const { run, error } = useTask()
const item = shallowRef<AssessmentDetail>()
const latest = computed(() => item.value?.history.find(h => !h.supersededAt && h.id !== item.value?.id))
async function load() {
  item.value = await session.api('assessments/' + route.params.id)
}
let initialLoad: Promise<unknown> | undefined
watch(() => route.params.id, () => { item.value = undefined; initialLoad = run(load) }, { immediate: true })
onServerPrefetch(() => initialLoad)
// A review produces a new judgement. Showing it loads the page again.
async function reviewed() {
  await run(load)
  if (latest.value) await router.replace('/assessments/' + latest.value.id)
}
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!item" class="ds-panel"><SkeletonBlock :rows="8" /></section>
  <article v-if="item">
    <header class="ds-head"><h1 class="ds-title">{{ item.vulnerability?.key ?? t('alerts.dataGap') }} · {{ item.component?.name ?? categories[item.category] }}</h1>
      <div class="row tags">
        <span class="ds-status" :data-tone="item.verdict === 'confirmed' ? 'danger' : undefined">{{ verdicts[item.verdict] }}</span>
        <SeverityBadge v-if="item.vulnerability" :score="item.score" :kev="item.kev" :urgency="item.urgency" :show-unscored="item.verdict !== 'not_affected'" />
        <CodeUsageBadge
          v-if="item.verdict === 'confirmed' || item.codeUsage"
          :verdict="item.codeUsage?.verdict ?? item.codeUsageVerdict ?? null"
          :confidence="item.codeUsage?.confidence ?? null"
          :reviewed="Boolean(item.codeUsage?.reviewedBy || item.codeUsage?.reviewedAt)"
        />
        <span v-if="item.disputed" class="ds-status">{{ t('alerts.sourcesDisagree') }}</span>
        <span>{{ t('alerts.assessed', { createdAt: time(item.createdAt) }) }}</span><span>{{ t('alerts.ruleVersion', { ruleVersion: item.ruleVersion }) }}</span>
      </div>
    </header>
    <p v-if="!item.current" role="status">{{ t('alerts.thisAssessmentIsNoLonger', { closedReason: item.closedReason ? t('alerts.closedreason', { closedReason: closedReasons[item.closedReason] }) : '' }) }}
      <RouterLink v-if="latest" :to="'/assessments/' + latest.id">{{ t('alerts.viewCurrentAssessment') }}</RouterLink></p>
    <section class="ds-panel">
      <h2>{{ t('alerts.reason') }}</h2>
      <p>{{ t('alerts.reasontext', { reasonText: reasonText(item.reason) }) }}</p>
      <dl>
        <dt>{{ t('common.service') }}</dt><dd>{{ item.service.name }}</dd>
        <dt>{{ t('alerts.sbom') }}</dt><dd><RouterLink :to="'/sboms/' + item.sbomId">{{ t('alerts.buildVersion', { buildName: item.build.name, version: item.build.version }) }}</RouterLink></dd>
        <template v-if="item.component"><dt>{{ t('alerts.component') }}</dt><dd>{{ item.component.purl ?? item.component.name }} · {{ item.component.version || t('common.noVersion') }} · {{ categories[item.category] }}</dd></template>
      </dl>
      <p v-if="item.exempt" class="muted">{{ t('alerts.thisBuildIsMarkedAs') }}</p>
      <DependencyPaths v-if="item.component" :paths="item.paths" :parents="item.parents" :component="{ ...item.component, category: item.category }" />
    </section>
    <section v-if="item.verdict === 'confirmed' || item.codeUsage" class="ds-panel" aria-labelledby="assessment-code-usage-title">
      <h2 id="assessment-code-usage-title">{{ t('alerts.codeUsageAnalysis') }}</h2>
      <CodeUsagePanel
        :assessment-id="item.id"
        :verdict="item.verdict"
        :current="item.current"
        :can-work="item.canWork"
        :source="item.codeUsage?.source ?? null"
        :code-usage="item.codeUsage"
        @changed="run(load)"
      />
    </section>
    <AssessmentEvidence v-if="item.vulnerability" :evidence="item.evidence" :scores="item.scores" />
    <AssessmentReview v-if="item.vulnerability" :key="item.id" :assessment="item" :allowed="!!session.security && item.current" @saved="reviewed" />
    <section v-if="item.history.length > 1" class="ds-panel">
      <h2>{{ t('alerts.assessmentHistory') }}</h2>
      <div v-for="h in item.history" :key="h.id" class="record">
        <RouterLink :to="'/assessments/' + h.id">{{ verdicts[h.verdict] }}</RouterLink>
        <span v-if="h.urgency !== 'none'"> · {{ urgencies[h.urgency] }}</span>
        <span v-if="h.score !== null"> · {{ severityTier(h.score).text }}</span>
        <span v-else-if="item.vulnerability && h.verdict !== 'not_affected'">{{ t('alerts.cvssUnscored') }}</span>
        <div class="muted">{{ reasonText(h.reason) }} · {{ time(h.createdAt) }}{{ h.supersededAt ? t('alerts.to2', { supersededAt: time(h.supersededAt) }) : t('alerts.onward') }}</div>
      </div>
    </section>
  </article>
</template>

<style scoped>
dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .35rem 1rem; }
dt { color: light-dark(#475569, var(--ds-dark-muted)); }
dd { margin: 0; overflow-wrap: anywhere; }
</style>
