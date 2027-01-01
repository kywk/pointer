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
import ServiceEnvironments from './ServiceEnvironments.vue'
import ServiceIngestTokens from './ServiceIngestTokens.vue'
import ServiceTabs from './ServiceTabs.vue'
import ServiceTrail from './ServiceTrail.vue'
import ServiceTrend from './ServiceTrend.vue'
import SeverityBadge from './SeverityBadge.vue'
import VexExportButtons from './VexExportButtons.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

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
        <template v-if="service.canManage"><button type="button" @click="editing = 'item'">{{ t('assets.manageService') }}</button><button type="button" @click="editing = 'grants'">{{ t('assets.collaborationAccess') }}</button></template>
        <ExportMenu><VexExportButtons :service-id="id" /></ExportMenu>
      </div>
      <div class="row tags"><RiskSummary :alerts="service.alerts" :comparison="service.comparison" /><span>{{ service.team ? t('assets.owningTeam2', { teamName: service.team.name }) : t('assets.noOwningTeam') }}</span></div>
    </header>
    <OrganizationEditor v-if="editing === 'item'" kind="services" :item="{ ...service, disabledAt: null }" class="editor" @saved="saved" @close="editing = undefined" />
    <ServiceEditor v-if="editing === 'grants'" :service="service" class="editor" @saved="saved(true)" @close="editing = undefined" />
    <ServiceTabs :service-id="id" :tokens="service.canDeploy" />
    <div v-show="!settingTokens">
      <template v-if="facts">
        <section class="ds-panel">
          <div class="ds-panel-head"><h2>{{ t('assets.openAlerts') }}</h2>
            <div class="row"><RouterLink :to="{ path: '/assessments', query: { service: id } }">{{ t('assets.assessments') }}</RouterLink><RouterLink :to="{ path: '/alerts', query: { service: id } }">{{ t('assets.allAlerts') }}</RouterLink></div></div>
          <p v-if="!facts.alerts.total">{{ service.comparison === 'done' ? t('assets.thereAreNoOpenAlerts') : t('assets.comparison', { comparison: unassessed[service.comparison] }) }}</p>
          <article v-for="a in facts.alerts.items" :key="a.id" class="record">
            <RouterLink :to="'/alerts/' + a.id"><strong>{{ a.vulnerability.key }}</strong></RouterLink>
            <div class="row tags"><SeverityBadge :score="a.score" :kev="a.kev" :urgency="a.urgency" :closed="Boolean(a.closedAt)" /><span class="ds-status">{{ states[a.state] }}</span>
              <span>{{ a.environment ? a.environment.name : t('common.buildWarning') }}</span><span>{{ a.assignee ? t('common.owner', { assigneeName: a.assignee.name }) : t('common.noOwner') }}</span>
              <RouterLink :to="vulnerabilityPath(a.vulnerability.key)">{{ t('assets.aboutTheVulnerability') }}</RouterLink></div>
          </article>
          <p v-if="facts.alerts.total > facts.alerts.items.length" class="muted">{{ t('assets.openAlert', { count: facts.alerts.total }) }}</p>
        </section>
        <section v-if="!facts.environments.length" class="ds-panel"><h2>{{ t('assets.deployments3') }}</h2><p>{{ t('assets.noDeploymentRecordsYetWhere') }}</p></section>
        <DeployedEnvironment v-for="e in facts.environments" :key="e.id" :environment="e" />
        <InventoryCoverage :sboms="facts.sboms" />
      </template>
      <section v-else-if="!error" class="ds-panel"><SkeletonBlock :rows="8" /></section>
      <ServiceTrend v-if="facts || error" :service-id="id" />
    </div>
    <div v-if="service.canDeploy" v-show="settingTokens" :key="id">
      <ServiceEnvironments :service-id="id" :can-manage="service.canManage" @changed="show" />
      <ServiceIngestTokens :service-id="id" />
    </div>
  </template>
</template>

<style scoped>
.editor { margin-bottom: 20px; }
</style>
