<script setup lang="ts">
import { onMounted, shallowRef, useTemplateRef } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import type { Environment } from './deployment'
import type { Service } from './exposure'
import ServiceTrail from './ServiceTrail.vue'
import ServiceTabs from './ServiceTabs.vue'
import DeployedEnvironment from './DeployedEnvironment.vue'
import DeploymentEntry from './DeploymentEntry.vue'
import DeploymentHistory from './DeploymentHistory.vue'
import { t } from './i18n'

const id = Number(useRoute().params.id)
const session = useSession()
const { run, error } = useTask()
const service = shallowRef<Service>()
const environments = shallowRef<Environment[]>()
const history = useTemplateRef('history')
function load() {
  return run(async () => {
    service.value ??= await session.api<Service>('services/' + id)
    environments.value = (await session.api<{ items: Environment[] }>('services/' + id + '/deployments')).items
  })
}
function saved() {
  load()
  history.value?.load()
}
onMounted(load)
</script>

<template>
  <ServiceTrail :project="service?.project" :service="service" :page="{ to: '/services/' + id + '/deployments', name: t('assets.deployments') }" />
  <header class="ds-head"><h1 class="ds-title">{{ t('assets.deployments2', { serviceName: service ? service.name + ' · ' : '' }) }}</h1></header>
  <ServiceTabs :service-id="id" :tokens="service?.canDeploy" />
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-if="environments && !environments.length" class="ds-panel">
    <p>{{ t('assets.noDeploymentRecordsYetWhere') }}</p>
    <p class="muted">{{ t('assets.aCdPipelineCanReport') }}</p>
  </section>
  <DeployedEnvironment v-for="e in environments" :key="e.id" :environment="e" />
  <DeploymentEntry v-if="service?.canDeploy && environments" :service-id="id" :environments="environments.map(e => e.name)" @saved="saved" />
  <DeploymentHistory v-if="environments" ref="history" :service-id="id" />
</template>
