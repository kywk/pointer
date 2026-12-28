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
  <section v-else-if="busy && !item"><SkeletonBlock :rows="6" /></section>
  <article v-if="item" :key="item.id">
    <div class="row spread header-top">
      <div>
        <h1><span class="mono">{{ item.vulnerability.key }}</span> · {{ item.service.name }}</h1>
        <div class="row tags">
          <SeverityBadge :score="item.score" :kev="item.kev" :urgency="item.urgency" :closed="Boolean(item.closedAt)" />
          <CodeUsageBadge :verdict="item.codeUsageVerdict" :reviewed="headerReviewed" />
          <span class="tag">{{ states[item.state] }}</span>
          <span>{{ kinds[item.kind] }}{{ item.environment ? ' ' + item.environment.name : '' }}</span>
          <span>{{ time(item.openedAt) }} 發現</span><span v-if="item.closedAt">{{ time(item.closedAt) }} 結束</span>
          <span>{{ item.assignee ? '負責人 ' + item.assignee.name : '尚無負責人' }}</span>
        </div>
      </div>
      <div class="row header-exports">
        <ReportExportButtons
          :base-path="'alerts/' + item.id + '/report'"
          :filename-prefix="'pointer-alert-' + item.id + '-' + item.vulnerability.key + '-report'"
        />
        <VexExportButtons :service-id="item.service.id" />
      </div>
    </div>
    <p v-if="standings[item.standing] && !item.closedAt" role="status" class="warning">{{ standings[item.standing] }}。</p>
    <p v-if="item.acceptedUntil" role="status">已接受風險至 {{ time(item.acceptedUntil) }}。漏洞仍然存在，到期未修復會重新開啟。</p>
    <p v-if="item.predecessor">此案延續 <RouterLink :to="'/alerts/' + item.predecessor.id">告警 #{{ item.predecessor.id }}</RouterLink>，前案於 {{ time(item.predecessor.closedAt) }} 結束。</p>
    <p v-if="item.successor">後續由 <RouterLink :to="'/alerts/' + item.successor.id">告警 #{{ item.successor.id }}</RouterLink> 追蹤。</p>

    <div class="stage-block">
      <h2>區塊一：版本與部署影響</h2>
      <AlertVersions :alert="item" />
    </div>

    <div class="stage-block">
      <h2>區塊二：受影響功能面與程式碼使用分析</h2>
      <VulnerableSurfaceSection :vulnerability-key="item.vulnerability.key" />
      <section aria-labelledby="alert-code-usage-title">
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
    </div>

    <AlertActions :alert="item" @changed="changed" />
    <RiskAcceptance :alert="item" @changed="changed" />
    <AlertHistory ref="history" :alert-id="item.id" />
  </article>
</template>

<style scoped>
.header-top { align-items: flex-start; gap: 12px; }
.header-exports { align-items: flex-start; flex-wrap: wrap; gap: 8px; }
.stage-block { margin-top: 24px; }
.stage-block > h2 { margin-bottom: 8px; }
h3 { font-size: 1rem; margin: 0 0 8px; }
</style>
