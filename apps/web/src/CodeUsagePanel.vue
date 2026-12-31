<script setup lang="ts">
import { labelMap, t } from './i18n'
import { computed, shallowRef } from 'vue'
import CodeUsageBadge from './CodeUsageBadge.vue'
import SuccessNotice from './SuccessNotice.vue'
import { useSession } from './session'
import { time } from './labels'
import { sourceProviders } from './inventory'
import { messageOf } from './useTask'
import {
  failureReasonText,
  type CallSite,
  type CodeUsageAssessment,
  type SourceCoordinates,
} from './codeUsage'

const props = withDefaults(defineProps<{
  assessmentId: number
  verdict: string
  current?: boolean
  alertClosed?: boolean
  canWork: boolean
  source?: SourceCoordinates | null
  codeUsage?: CodeUsageAssessment | null
  componentLabel?: string
}>(), {
  current: true,
  alertClosed: false,
  source: null,
  codeUsage: null,
  componentLabel: '',
})

const emit = defineEmits<{ changed: [] }>()
const session = useSession()

const busy = shallowRef(false)
const error = shallowRef('')
const notice = shallowRef('')
const confirmMode = shallowRef<'not_used' | 'used' | null>(null)
const confirmAction = shallowRef<'exclude' | 'downgrade'>('downgrade')
const confirmNote = shallowRef('')

const cu = computed(() => props.codeUsage ?? null)
const effectiveSource = computed(() => cu.value?.source ?? props.source ?? null)
const reviewed = computed(() => Boolean(cu.value?.reviewedBy || cu.value?.reviewedAt))
const canMutate = computed(() => props.canWork && props.verdict === 'confirmed' && props.current && !props.alertClosed)
const canConfirmNotUsed = computed(() =>
  canMutate.value && cu.value !== null && ['not_used', 'possibly_used', 'used'].includes(cu.value.verdict),
)
const canOverrideUsed = computed(() => canMutate.value)
const analyzeLabel = computed(() => {
  if (!cu.value) return t('alerts.runCodeUsageAnalysis')
  if (cu.value.verdict === 'undetermined') return t('alerts.retryAnalysis')
  return t('alerts.forceANewAnalysis')
})

const callSiteKinds: Record<NonNullable<CallSite['kind']>, string> = labelMap({
  direct_call: 'alerts.directCall',
  indirect_call: 'alerts.indirectCall',
  reflection: 'alerts.reflectiveCall',
  config: 'alerts.configurationReference',
  import: 'alerts.moduleImport',
  other: 'common.other',
})

const copiedSha = shallowRef(false)
async function copySha(sha: string) {
  try {
    await navigator.clipboard.writeText(sha)
    copiedSha.value = true
    setTimeout(() => { copiedSha.value = false }, 2000)
  } catch { /* Clipboard unavailable in non-secure context. */ }
}

const reviewActionLabels: Record<string, string> = labelMap({
  exclude: 'alerts.excludeNotAffected',
  downgrade: 'alerts.downgradeAlertPriority',
})

function openConfirm(mode: 'not_used' | 'used') {
  confirmMode.value = mode
  confirmAction.value = 'downgrade'
  confirmNote.value = ''
  error.value = ''
}

function cancelConfirm() {
  confirmMode.value = null
  confirmNote.value = ''
}

async function triggerAnalyze() {
  if (busy.value || !canMutate.value) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const force = Boolean(cu.value)
    const res = await session.api<{ analysisJobId: number | null; codeUsage: CodeUsageAssessment }>(
      `assessments/${props.assessmentId}/code-usage/analyze`,
      'POST',
      { force },
    )
    if (res.codeUsage.verdict === 'pending') {
      notice.value = t('alerts.theManagedAgentJobIs')
    } else if (res.codeUsage.verdict === 'undetermined') {
      notice.value = t('alerts.theAnalysisResultWasUpdated')
    } else {
      notice.value = t('alerts.codeUsageAnalysisFinished')
    }
    emit('changed')
  } catch (e) {
    error.value = messageOf(e)
  } finally {
    busy.value = false
  }
}

async function submitConfirm() {
  if (busy.value || !confirmMode.value || !canMutate.value) return
  const note = confirmNote.value.trim()
  if (!note) return
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    const payload = confirmMode.value === 'not_used'
      ? { conclusion: 'not_used', action: confirmAction.value, note }
      : { conclusion: 'used', note }
    await session.api<CodeUsageAssessment>(
      `assessments/${props.assessmentId}/code-usage/confirm`,
      'POST',
      payload,
    )
    confirmMode.value = null
    confirmNote.value = ''
    notice.value = t('alerts.theManualConfirmationWasSaved')
    emit('changed')
  } catch (e) {
    error.value = messageOf(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <article class="record usage-panel">
    <div class="row spread header-row">
      <div class="row tags">
        <strong v-if="componentLabel">{{ componentLabel }}</strong>
        <CodeUsageBadge :verdict="cu?.verdict ?? null" :confidence="cu?.confidence ?? null" :reviewed="reviewed" />
        <RouterLink :to="'/assessments/' + assessmentId">{{ t('alerts.assessment', { assessmentId }) }}</RouterLink>
      </div>
      <div v-if="cu" class="row tags">
        <span>{{ cu.triggerKind === 'manual' ? t('alerts.startedManually') : t('alerts.startedAutomatically') }}</span>
        <span v-if="cu.triggeredBy">{{ t('alerts.startedBy', { triggeredByName: cu.triggeredBy.name }) }}</span>
        <span v-if="cu.cachedFromId">{{ t('alerts.reusedResult', { cachedFromId: cu.cachedFromId }) }}</span>
        <span>{{ t('common.updated', { updatedAt: time(cu.updatedAt) }) }}</span>
      </div>
    </div>

    <p v-if="error" role="alert">{{ error }}</p>
    <SuccessNotice v-model="notice" />

    <div class="source-block">
      <strong>{{ t('alerts.sourceCoordinates') }}</strong>
      <dl v-if="effectiveSource && (effectiveSource.repoUrl || effectiveSource.commitSha || effectiveSource.branch || effectiveSource.sourceProvider)" class="meta-grid">
        <template v-if="effectiveSource.sourceProvider">
          <dt>{{ t('alerts.hostingPlatform') }}</dt>
          <dd>{{ sourceProviders[effectiveSource.sourceProvider] ?? effectiveSource.sourceProvider }}</dd>
        </template>
        <dt>{{ t('alerts.repository') }}</dt>
        <dd><code v-if="effectiveSource.repoUrl">{{ effectiveSource.repoUrl }}</code><span v-else class="muted">{{ t('alerts.notProvided') }}</span></dd>
        <dt>{{ t('alerts.branch') }}</dt>
        <dd><code v-if="effectiveSource.branch">{{ effectiveSource.branch }}</code><span v-else class="muted">{{ t('alerts.notSpecified') }}</span></dd>
        <dt>Commit SHA</dt>
        <dd class="row">
          <template v-if="effectiveSource.commitSha">
            <code class="mono">{{ effectiveSource.commitSha }}</code>
            <button type="button" class="quiet copy-inline" @click="copySha(effectiveSource.commitSha)">{{ copiedSha ? t('alerts.copied') : t('alerts.copy') }}</button>
          </template>
          <span v-else class="muted">{{ t('alerts.notProvided') }}</span>
        </dd>
      </dl>
      <p v-else class="muted">{{ t('alerts.noSourceCoordinatesLinked') }}</p>
    </div>

    <p v-if="!cu" class="muted">
      {{ t('alerts.codeUsageAnalysisHasNot') }}
    </p>

    <template v-else>
      <p v-if="cu.verdict === 'not_used' && !reviewed" role="status" class="warning">
        {{ t('alerts.aiFindingNeedsConfirmationReview') }}
      </p>
      <p v-else-if="cu.verdict === 'undetermined'" role="status" class="warning">
        {{ t('alerts.undeterminedDoNotTreatThis', { failureReason: cu.failureReason ? t('alerts.failurereasontext', { failureReasonText: failureReasonText(cu.failureReason) }) : '' }) }}
      </p>
      <p v-else-if="cu.verdict === 'pending'" role="status">
        {{ t('alerts.theManagedAgentIsAnalyzing') }}
      </p>

      <p v-if="cu.searchScope" class="scope-line">
        <strong>{{ t('alerts.searchScope') }}</strong>{{ cu.searchScope }}
      </p>

      <div v-if="cu.evidenceChain.length" class="evidence-block">
        <strong>{{ t('alerts.dependencyPathCallSite') }}</strong>
        <ol class="chain-list">
          <li v-for="(item, idx) in cu.evidenceChain" :key="idx" class="chain-item">
            <div class="dep-path">
              <template v-if="item.dependencyPath.length">
                <span v-for="(step, sIdx) in item.dependencyPath" :key="step.id">
                  {{ step.name }} {{ step.version }}<template v-if="sIdx < item.dependencyPath.length - 1"> → </template>
                </span>
                <span> → </span>
              </template>
              <span class="muted">{{ t('alerts.callSite') }}</span>
            </div>
            <ul class="callsite-list">
              <li v-for="(site, cIdx) in item.callSites" :key="`${site.file}-${site.line}-${cIdx}`">
                <div class="row tags">
                  <code class="mono">{{ site.file }}:{{ site.line }}{{ site.column ? ':' + site.column : '' }}</code>
                  <code v-if="site.symbol">{{ site.symbol }}</code>
                  <span v-if="site.kind" class="ds-status">{{ callSiteKinds[site.kind] ?? site.kind }}</span>
                </div>
                <pre v-if="site.snippet" class="snippet" tabindex="0" role="region" :aria-label="t('alerts.codeExcerptFrom', { file: site.file })"><code>{{ site.snippet }}</code></pre>
              </li>
            </ul>
          </li>
        </ol>
      </div>

      <div v-if="cu.reviewedBy || cu.reviewedAt" class="audit-block">
        <strong>{{ t('alerts.manualConfirmationRecord') }}</strong>
        <p class="muted">
          {{ t('alerts.conclusion2', { reviewConclusion: cu.reviewConclusion === 'used' ? t('alerts.overriddenAsUsed') : t('alerts.confirmedAsNotUsed') }) }}
          <template v-if="cu.reviewAction">{{ t('alerts.decision', { reviewAction: reviewActionLabels[cu.reviewAction] ?? cu.reviewAction }) }}</template>
          <template v-if="cu.reviewedBy">{{ t('alerts.confirmedBy', { reviewedByName: cu.reviewedBy.name }) }}</template>
          <template v-if="cu.reviewedAt"> · {{ time(cu.reviewedAt) }}</template>
        </p>
        <p v-if="cu.reviewNote" class="review-note">{{ cu.reviewNote }}</p>
      </div>
    </template>

    <div v-if="canMutate" class="actions-block">
      <div class="row action-buttons">
        <button type="button" :disabled="busy" @click="triggerAnalyze">{{ analyzeLabel }}</button>
        <button
          v-if="canConfirmNotUsed"
          type="button"
          class="quiet"
          :disabled="busy"
          @click="openConfirm('not_used')"
        >{{ t('alerts.confirmNotUsed') }}</button>
        <button
          v-if="canOverrideUsed"
          type="button"
          class="quiet"
          :disabled="busy"
          @click="openConfirm('used')"
        >{{ t('alerts.overrideAsUsed') }}</button>
      </div>

      <form v-if="confirmMode" class="confirm-form" @submit.prevent="submitConfirm">
        <strong>{{ confirmMode === 'not_used' ? t('alerts.confirmAsNotUsedManual') : t('alerts.overrideAsUsedManualReview') }}</strong>
        <fieldset v-if="confirmMode === 'not_used'" class="plain radio-group">
          <legend>{{ t('alerts.decision2') }}</legend>
          <label class="radio-option">
            <input v-model="confirmAction" type="radio" name="reviewAction" value="downgrade" />
            {{ t('alerts.downgradeAlertPriorityMoveTo') }}
          </label>
          <label class="radio-option">
            <input v-model="confirmAction" type="radio" name="reviewAction" value="exclude" />
            {{ t('alerts.excludeAffectedVersionsClosesAs') }}
          </label>
        </fieldset>
        <label>
          {{ t('alerts.rationaleRequired') }}
          <textarea v-model.trim="confirmNote" rows="2" maxlength="2000" required :placeholder="t('alerts.describeTheCallSitesOr')" />
        </label>
        <div class="row">
          <button type="submit" :disabled="busy || !confirmNote.trim()">{{ t('alerts.submitConfirmation') }}</button>
          <button type="button" class="quiet" :disabled="busy" @click="cancelConfirm">{{ t('common.cancel') }}</button>
        </div>
      </form>
    </div>
  </article>
</template>

<style scoped>
.usage-panel {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
}

.usage-panel code { overflow-wrap: anywhere; }
.snippet code { overflow-wrap: normal; }

.mono {
  font-variant-numeric: tabular-nums;
}

.meta-grid {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 4px 12px;
  margin: 6px 0 0;
}

.source-block p,
.scope-line,
.audit-block p {
  margin: 4px 0 0;
}

.chain-list {
  margin: 6px 0 0;
  padding-left: 1.2rem;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
}

.callsite-list {
  list-style: none;
  margin: 4px 0 0;
  padding-left: 0;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 8px;
}

.snippet {
  margin: 4px 0 0;
  padding: 8px 10px;
  border-radius: var(--radius-sm);
  background: light-dark(#f6f9fc, var(--ds-dark-lane));
  border: 1px solid var(--rule);
  overflow-x: auto;
  font-size: 13px;
}

.audit-block {
  border-top: 1px solid var(--rule);
  padding-top: 8px;
}

.review-note {
  white-space: pre-line;
}

.actions-block {
  border-top: 1px solid var(--rule);
  padding-top: 10px;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 10px;
}

.confirm-form {
  padding-top: 8px;
  border-top: 1px dashed var(--rule);
}

.radio-group {
  gap: 6px;
}

.radio-option {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 400;
}

@media (max-width: 640px) {
  .meta-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
