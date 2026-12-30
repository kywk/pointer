<script setup lang="ts">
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
  if (!cu.value) return '執行程式碼使用分析'
  if (cu.value.verdict === 'undetermined') return '重試分析'
  return '強制重新分析'
})

const callSiteKinds: Record<NonNullable<CallSite['kind']>, string> = {
  direct_call: '直接呼叫',
  indirect_call: '間接呼叫',
  reflection: '反射呼叫',
  config: '設定參照',
  import: '模組匯入',
  other: '其他',
}

const copiedSha = shallowRef(false)
async function copySha(sha: string) {
  try {
    await navigator.clipboard.writeText(sha)
    copiedSha.value = true
    setTimeout(() => { copiedSha.value = false }, 2000)
  } catch { /* Clipboard unavailable in non-secure context. */ }
}

const reviewActionLabels: Record<string, string> = {
  exclude: '排除（確認不受影響）',
  downgrade: '降級告警優先度',
}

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
      notice.value = '已排程受控分析代理作業。'
    } else if (res.codeUsage.verdict === 'undetermined') {
      notice.value = '已更新分析結果（目前為無法判定）。'
    } else {
      notice.value = '已完成程式碼使用分析。'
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
    notice.value = '已儲存人工確認結果並更新狀態。'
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
        <RouterLink :to="'/assessments/' + assessmentId">判定 #{{ assessmentId }}</RouterLink>
      </div>
      <div v-if="cu" class="row tags">
        <span>{{ cu.triggerKind === 'manual' ? '手動觸發' : '自動觸發' }}</span>
        <span v-if="cu.triggeredBy">觸發者 {{ cu.triggeredBy.name }}</span>
        <span v-if="cu.cachedFromId">重用快取 #{{ cu.cachedFromId }}</span>
        <span>更新 {{ time(cu.updatedAt) }}</span>
      </div>
    </div>

    <p v-if="error" role="alert">{{ error }}</p>
    <SuccessNotice v-model="notice" />

    <div class="source-block">
      <strong>原始碼座標</strong>
      <dl v-if="effectiveSource && (effectiveSource.repoUrl || effectiveSource.commitSha || effectiveSource.branch || effectiveSource.sourceProvider)" class="meta-grid">
        <template v-if="effectiveSource.sourceProvider">
          <dt>代管平台</dt>
          <dd>{{ sourceProviders[effectiveSource.sourceProvider] ?? effectiveSource.sourceProvider }}</dd>
        </template>
        <dt>儲存庫</dt>
        <dd><code v-if="effectiveSource.repoUrl">{{ effectiveSource.repoUrl }}</code><span v-else class="muted">未提供</span></dd>
        <dt>分支</dt>
        <dd><code v-if="effectiveSource.branch">{{ effectiveSource.branch }}</code><span v-else class="muted">未指定</span></dd>
        <dt>Commit SHA</dt>
        <dd class="row">
          <template v-if="effectiveSource.commitSha">
            <code class="mono">{{ effectiveSource.commitSha }}</code>
            <button type="button" class="quiet copy-inline" @click="copySha(effectiveSource.commitSha)">{{ copiedSha ? '已複製' : '複製' }}</button>
          </template>
          <span v-else class="muted">未提供</span>
        </dd>
      </dl>
      <p v-else class="muted">未綁定原始碼座標</p>
    </div>

    <p v-if="!cu" class="muted">
      尚未執行第二階段程式碼使用分析，目前仍以第一階段版本命中狀態為準。
    </p>

    <template v-else>
      <p v-if="cu.verdict === 'not_used' && !reviewed" role="status" class="warning">
        AI 研判，待人工確認：請檢視搜尋範圍後決定維持觀察、降級或排除。
      </p>
      <p v-else-if="cu.verdict === 'undetermined'" role="status" class="warning">
        無法判定{{ cu.failureReason ? '：' + failureReasonText(cu.failureReason) : '' }}。未完成確認前不得視為不受影響。
      </p>
      <p v-else-if="cu.verdict === 'pending'" role="status">
        受控分析代理正在分析原始碼呼叫點，完成前不得視為不受影響。
      </p>

      <p v-if="cu.searchScope" class="scope-line">
        <strong>搜尋範圍：</strong>{{ cu.searchScope }}
      </p>

      <div v-if="cu.evidenceChain.length" class="evidence-block">
        <strong>相依路徑 → 程式碼呼叫點</strong>
        <ol class="chain-list">
          <li v-for="(item, idx) in cu.evidenceChain" :key="idx" class="chain-item">
            <div class="dep-path">
              <template v-if="item.dependencyPath.length">
                <span v-for="(step, sIdx) in item.dependencyPath" :key="step.id">
                  {{ step.name }} {{ step.version }}<template v-if="sIdx < item.dependencyPath.length - 1"> → </template>
                </span>
                <span> → </span>
              </template>
              <span class="muted">呼叫點</span>
            </div>
            <ul class="callsite-list">
              <li v-for="(site, cIdx) in item.callSites" :key="`${site.file}-${site.line}-${cIdx}`">
                <div class="row tags">
                  <code class="mono">{{ site.file }}:{{ site.line }}{{ site.column ? ':' + site.column : '' }}</code>
                  <code v-if="site.symbol">{{ site.symbol }}</code>
                  <span v-if="site.kind" class="tag">{{ callSiteKinds[site.kind] ?? site.kind }}</span>
                </div>
                <pre v-if="site.snippet" class="snippet" tabindex="0" role="region" :aria-label="site.file + ' 程式片段'"><code>{{ site.snippet }}</code></pre>
              </li>
            </ul>
          </li>
        </ol>
      </div>

      <div v-if="cu.reviewedBy || cu.reviewedAt" class="audit-block">
        <strong>人工確認稽核紀錄</strong>
        <p class="muted">
          結論：{{ cu.reviewConclusion === 'used' ? '覆寫為確認使用' : '確認未使用' }}
          <template v-if="cu.reviewAction"> · 處置：{{ reviewActionLabels[cu.reviewAction] ?? cu.reviewAction }}</template>
          <template v-if="cu.reviewedBy"> · 確認者 {{ cu.reviewedBy.name }}</template>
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
        >確認未使用</button>
        <button
          v-if="canOverrideUsed"
          type="button"
          class="quiet"
          :disabled="busy"
          @click="openConfirm('used')"
        >覆寫為確認使用</button>
      </div>

      <form v-if="confirmMode" class="confirm-form" @submit.prevent="submitConfirm">
        <strong>{{ confirmMode === 'not_used' ? '確認未使用（人工覆核）' : '覆寫為確認使用（人工覆核）' }}</strong>
        <fieldset v-if="confirmMode === 'not_used'" class="plain radio-group">
          <legend>處置方式</legend>
          <label class="radio-option">
            <input v-model="confirmAction" type="radio" name="reviewAction" value="downgrade" />
            降級告警優先度（轉為持續觀察）
          </label>
          <label class="radio-option">
            <input v-model="confirmAction" type="radio" name="reviewAction" value="exclude" />
            排除受影響版本（符合條件時以不受影響結案）
          </label>
        </fieldset>
        <label>
          確認依據（必填）
          <textarea v-model.trim="confirmNote" rows="2" maxlength="2000" required placeholder="請說明人工確認的程式呼叫點或配置依據" />
        </label>
        <div class="row">
          <button type="submit" :disabled="busy || !confirmNote.trim()">送出確認</button>
          <button type="button" class="quiet" :disabled="busy" @click="cancelConfirm">取消</button>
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
  background: #f6f9fc;
  border: 1px solid var(--rule);
  overflow-x: auto;
  font-size: 12.5px;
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

.radio-group legend {
  font-size: 0.92rem;
  font-weight: 600;
  margin-bottom: 4px;
}

.radio-option {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 450;
}

@media (max-width: 640px) {
  .meta-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
