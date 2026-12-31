<script setup lang="ts">
import type { Service } from './exposure'
import RiskSummary from './RiskSummary.vue'
import { t } from './i18n'

const { services, inProject = false } = defineProps<{ services: Service[]; inProject?: boolean }>()
defineSlots<{ actions?(props: { service: Service }): unknown }>()
const production = (s: Service) => !s.running ? t('assets.noProductionDeploymentRecords') : s.running.length ? t('assets.production2', { list: s.running.join(t('common.separator')) }) : t('assets.noVersionsRunningInProduction')
</script>

<template>
  <article v-for="service in services" :key="service.id" class="record">
    <div class="row spread">
      <div><RouterLink :to="'/services/' + service.id"><strong>{{ service.name }}</strong></RouterLink>
        <div class="muted">{{ service.team ? t('assets.owningTeam2', { teamName: service.team.name }) : t('assets.noOwningTeam') }}<template v-if="!inProject">{{ t('assets.project4') }} <RouterLink :to="'/projects/' + service.project.id">{{ service.project.name }}</RouterLink></template></div></div>
      <div class="row tags"><span>{{ service.canManage ? t('assets.owner') : service.canWork ? t('assets.canWorkOnAlerts') : t('assets.readOnly') }}</span><slot name="actions" :service="service" /></div>
    </div>
    <div class="row tags"><RiskSummary :alerts="service.alerts" :comparison="service.comparison" /><span>{{ production(service) }}</span></div>
    <div class="row links">
      <RouterLink :to="'/services/' + service.id + '/sboms'">{{ t('assets.sboms') }}</RouterLink>
      <RouterLink :to="'/services/' + service.id + '/deployments'">{{ t('assets.deployments') }}</RouterLink>
      <RouterLink :to="{ path: '/alerts', query: { service: service.id } }">{{ t('assets.alerts') }}</RouterLink>
      <RouterLink :to="{ path: '/assessments', query: { service: service.id } }">{{ t('assets.assessments') }}</RouterLink>
    </div>
  </article>
</template>

<style scoped>
.tags { margin-top: .35rem; }
.links { margin-top: .35rem; gap: .3rem 1rem; font-size: 13px; }
</style>
