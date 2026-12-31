<script setup lang="ts">
import { computed, onServerPrefetch, shallowRef, useTemplateRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { kinds, standings, states, type AlertDetail } from './alert'
import AlertActions from './AlertActions.vue'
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

const route = useRoute()
const session = useSession()
const { run, busy, error } = useTask()
const item = shallowRef<AlertDetail>()
const history = useTemplateRef('history')
const parts = [
  { id: 'versions', name: '版本與部署', title: '版本與部署影響', icon: 'server' },
  { id: 'code', name: '程式碼使用', title: '受影響功能面與程式碼使用分析', icon: 'code' },
  { id: 'work', name: '處理與歷程', title: '處理與歷程', icon: 'checklist' },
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
        <span>{{ time(item.openedAt) }} 發現</span><span v-if="item.closedAt">{{ time(item.closedAt) }} 結束</span>
        <span>{{ item.assignee ? '負責人 ' + item.assignee.name : '尚無負責人' }}</span>
      </div>
    </header>
    <p v-if="standings[item.standing] && !item.closedAt" role="status" class="warning">{{ standings[item.standing] }}。</p>
    <p v-if="item.acceptedUntil" role="status">已接受風險至 {{ time(item.acceptedUntil) }}。漏洞仍然存在，到期未修復會重新開啟。</p>
    <p v-if="item.requests.some(r => !r.decision)" role="status" class="warning">接受風險申請等待核准，詳見「處理與歷程」。</p>
    <p v-if="item.conflicts.length" role="status" class="warning">部署資料互相衝突，詳見「版本與部署」。</p>
    <p v-if="item.predecessor">此案延續 <RouterLink :to="'/alerts/' + item.predecessor.id">告警 #{{ item.predecessor.id }}</RouterLink>，前案於 {{ time(item.predecessor.closedAt) }} 結束。</p>
    <p v-if="item.successor">後續由 <RouterLink :to="'/alerts/' + item.successor.id">告警 #{{ item.successor.id }}</RouterLink> 追蹤。</p>

    <DetailTabs label="告警內容" :tabs="parts">
      <template #versions><AlertVersions :alert="item" /></template>
      <template #code>
        <VulnerableSurfaceSection :vulnerability-key="item.vulnerability.key" />
        <section class="ds-panel" aria-labelledby="alert-code-usage-title">
          <h3 id="alert-code-usage-title">建置程式碼使用分析</h3>
          <template v-for="v in item.versions" :key="v.id">
            <CodeUsagePanel
              v-if="v.assessment"
              :assessment-id="v.assessment.id"
              :verdict="v.assessment.verdict"
              :can-work="item.canWork"
              :alert-closed="Boolean(item.closedAt)"
              :source="v.source"
              :code-usage="v.codeUsage"
              :component-label="v.assessment.component + ' · 版本 ' + v.version + '（建置 ' + v.name + '）'"
              @changed="changed"
            />
            <article v-else class="record">
              <p class="muted">版本 {{ v.version }} · 建置 {{ v.name }}：尚未關聯版本比對判定，無法執行第二階段分析。</p>
            </article>
          </template>
        </section>
      </template>
      <template #work>
        <AlertActions :alert="item" @changed="changed" />
        <RiskAcceptance :alert="item" @changed="changed" />
        <AlertHistory ref="history" :alert-id="item.id" />
      </template>
    </DetailTabs>
  </article>
</template>
