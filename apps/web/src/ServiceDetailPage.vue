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
import InventoryCoverage from './InventoryCoverage.vue'
import OrganizationEditor from './OrganizationEditor.vue'
import RiskSummary from './RiskSummary.vue'
import ServiceEditor from './ServiceEditor.vue'
import ServiceIngestTokens from './ServiceIngestTokens.vue'
import ServiceTrail from './ServiceTrail.vue'
import ServiceTrend from './ServiceTrend.vue'
import SeverityBadge from './SeverityBadge.vue'
import VexExportButtons from './VexExportButtons.vue'
import SkeletonBlock from './SkeletonBlock.vue'

const route = useRoute()
const id = computed(() => Number(route.params.id))
const router = useRouter()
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
  <section v-else-if="!service"><SkeletonBlock :rows="8" /></section>
  <template v-if="service">
    <ServiceTrail :project="service.project" :service="service" />
    <div class="row spread header-top"><h1>{{ service.name }}</h1>
      <div class="row header-actions">
        <VexExportButtons :service-id="id" />
        <template v-if="service.canManage"><button type="button" class="quiet" @click="editing = 'item'">維護服務</button><button type="button" class="quiet" @click="editing = 'grants'">協作授權</button></template>
      </div></div>
    <OrganizationEditor v-if="editing === 'item'" kind="services" :item="{ ...service, disabledAt: null }" @saved="saved" @close="editing = undefined" />
    <ServiceEditor v-if="editing === 'grants'" :service="service" @saved="saved(true)" @close="editing = undefined" />
    <div class="row tags"><RiskSummary :alerts="service.alerts" :comparison="service.comparison" /><span>{{ service.team ? '主要團隊 ' + service.team.name : '尚未指定主要團隊' }}</span></div>
    <div class="row links">
      <RouterLink :to="'/services/' + id + '/sboms'">軟體清冊</RouterLink>
      <RouterLink :to="'/services/' + id + '/comparison'">比較清冊</RouterLink>
      <RouterLink :to="'/services/' + id + '/deployments'">部署狀態</RouterLink>
      <RouterLink :to="{ path: '/assessments', query: { service: id } }">風險判定</RouterLink>
    </div>
    <template v-if="facts">
      <section>
        <div class="row spread"><h2>未結告警</h2><RouterLink :to="{ path: '/alerts', query: { service: id } }">全部告警</RouterLink></div>
        <p v-if="!facts.alerts.total">{{ service.comparison === 'done' ? '目前沒有未結告警。' : unassessed[service.comparison] + '。' }}</p>
        <article v-for="a in facts.alerts.items" :key="a.id" class="record">
          <RouterLink :to="'/alerts/' + a.id"><strong>{{ a.vulnerability.key }}</strong></RouterLink>
          <div class="row tags"><SeverityBadge :score="a.score" :kev="a.kev" :urgency="a.urgency" :closed="Boolean(a.closedAt)" /><span class="tag">{{ states[a.state] }}</span>
            <span>{{ a.environment ? a.environment.name : '建置版本預警' }}</span><span>{{ a.assignee ? '負責人 ' + a.assignee.name : '尚無負責人' }}</span>
            <RouterLink :to="vulnerabilityPath(a.vulnerability.key)">漏洞說明</RouterLink></div>
        </article>
        <p v-if="facts.alerts.total > facts.alerts.items.length" class="muted">共 {{ facts.alerts.total }} 筆未結告警。</p>
      </section>
      <section v-if="!facts.environments.length"><h2>部署</h2><p>尚無部署紀錄，這個服務在哪裡運行仍屬未知。</p></section>
      <DeployedEnvironment v-for="e in facts.environments" :key="e.id" :environment="e" />
      <InventoryCoverage :sboms="facts.sboms" />
    </template>
    <section v-else-if="!error"><SkeletonBlock :rows="8" /></section>
    <template v-if="facts || error">
      <ServiceIngestTokens v-if="service.canDeploy" :service-id="id" />
      <ServiceTrend :service-id="id" />
    </template>
  </template>
</template>

<style scoped>
.header-top { align-items: flex-start; gap: 12px; }
.header-actions { align-items: flex-start; gap: 8px; }
.links { margin-top: .8rem; gap: .3rem 1.2rem; }
</style>
