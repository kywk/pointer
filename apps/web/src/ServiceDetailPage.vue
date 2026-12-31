<script setup lang="ts">
import { computed, onServerPrefetch, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { states, type AlertItem } from './alert'
import { vulnerabilityPath } from './reading'
import type { Environment } from './deployment'
import { unassessed, type Service } from './exposure'
import type { Sbom } from './inventory'
import DeployedEnvironment from './DeployedEnvironment.vue'
import ExportMenu from './ExportMenu.vue'
import InventoryCoverage from './InventoryCoverage.vue'
import OrganizationEditor from './OrganizationEditor.vue'
import RiskSummary from './RiskSummary.vue'
import ServiceEditor from './ServiceEditor.vue'
import ServiceIngestTokens from './ServiceIngestTokens.vue'
import ServiceTabs from './ServiceTabs.vue'
import ServiceTrail from './ServiceTrail.vue'
import ServiceTrend from './ServiceTrend.vue'
import SeverityBadge from './SeverityBadge.vue'
import VexExportButtons from './VexExportButtons.vue'
import SkeletonBlock from './SkeletonBlock.vue'

const route = useRoute()
const id = computed(() => Number(route.params.id))
const router = useRouter()
// The tokens are a setting of the service. The page stays the same, so typed text survives a look at the overview.
const settingTokens = computed(() => Boolean(service.value?.canDeploy) && route.query.view === 'tokens')
const editing = shallowRef<'item' | 'grants'>()
const session = useSession()
const { run, error } = useTask()
const service = shallowRef<Service>()
const facts = shallowRef<{ environments: Environment[]; sboms: Page<Sbom>; alerts: Page<AlertItem> }>()
const show = () => run(async () => {
  const serviceId = id.value
  const path = 'services/' + serviceId
  const details = Promise.all([session.api<{ items: Environment[] }>(path + '/deployments'),
    session.api<Page<Sbom>>(path + '/sboms?limit=20'), session.api<Page<AlertItem>>('alerts?state=active&limit=5&service=' + serviceId)])
  // Without access to the service, its own answer is the one to report.
  details.catch(() => {})
  service.value = await session.api(path)
  const [deployed, sboms, alerts] = await details
  facts.value = { environments: deployed.items, sboms, alerts }
})
let initialLoad: Promise<unknown> | undefined
watch(id, () => {
  service.value = undefined
  facts.value = undefined
  initialLoad = show()
}, { immediate: true })
onServerPrefetch(() => initialLoad)
// Afterwards the service may belong to others or be disabled.
function saved(stays: boolean) {
  editing.value = undefined
  if (stays) show()
  else router.push('/services')
}
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!service" class="ds-panel"><SkeletonBlock :rows="8" /></section>
  <template v-if="service">
    <ServiceTrail :project="service.project" :service="service" />
    <header class="ds-head">
      <h1 class="ds-title">{{ service.name }}</h1>
      <div class="ds-actions">
        <template v-if="service.canManage"><button type="button" @click="editing = 'item'">維護服務</button><button type="button" @click="editing = 'grants'">協作授權</button></template>
        <ExportMenu><VexExportButtons :service-id="id" /></ExportMenu>
      </div>
      <div class="row tags"><RiskSummary :alerts="service.alerts" :comparison="service.comparison" /><span>{{ service.team ? '主要團隊 ' + service.team.name : '尚未指定主要團隊' }}</span></div>
    </header>
    <OrganizationEditor v-if="editing === 'item'" kind="services" :item="{ ...service, disabledAt: null }" class="editor" @saved="saved" @close="editing = undefined" />
    <ServiceEditor v-if="editing === 'grants'" :service="service" class="editor" @saved="saved(true)" @close="editing = undefined" />
    <ServiceTabs :service-id="id" :tokens="service.canDeploy" />
    <div v-show="!settingTokens">
      <template v-if="facts">
        <section class="ds-panel">
          <div class="ds-panel-head"><h2>未結告警</h2>
            <div class="row"><RouterLink :to="{ path: '/assessments', query: { service: id } }">風險判定</RouterLink><RouterLink :to="{ path: '/alerts', query: { service: id } }">全部告警</RouterLink></div></div>
          <p v-if="!facts.alerts.total">{{ service.comparison === 'done' ? '目前沒有未結告警。' : unassessed[service.comparison] + '。' }}</p>
          <article v-for="a in facts.alerts.items" :key="a.id" class="record">
            <RouterLink :to="'/alerts/' + a.id"><strong>{{ a.vulnerability.key }}</strong></RouterLink>
            <div class="row tags"><SeverityBadge :score="a.score" :kev="a.kev" :urgency="a.urgency" :closed="Boolean(a.closedAt)" /><span class="ds-status">{{ states[a.state] }}</span>
              <span>{{ a.environment ? a.environment.name : '建置版本預警' }}</span><span>{{ a.assignee ? '負責人 ' + a.assignee.name : '尚無負責人' }}</span>
              <RouterLink :to="vulnerabilityPath(a.vulnerability.key)">漏洞說明</RouterLink></div>
          </article>
          <p v-if="facts.alerts.total > facts.alerts.items.length" class="muted">共 {{ facts.alerts.total }} 筆未結告警。</p>
        </section>
        <section v-if="!facts.environments.length" class="ds-panel"><h2>部署</h2><p>尚無部署紀錄，這個服務在哪裡運行仍屬未知。</p></section>
        <DeployedEnvironment v-for="e in facts.environments" :key="e.id" :environment="e" />
        <InventoryCoverage :sboms="facts.sboms" />
      </template>
      <section v-else-if="!error" class="ds-panel"><SkeletonBlock :rows="8" /></section>
      <ServiceTrend v-if="facts || error" :service-id="id" />
    </div>
    <div v-if="service.canDeploy" v-show="settingTokens"><ServiceIngestTokens :service-id="id" /></div>
  </template>
</template>

<style scoped>
.editor { margin-bottom: 20px; }
</style>
