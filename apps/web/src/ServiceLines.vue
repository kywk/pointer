<script setup lang="ts">
import type { Service } from './exposure'
import RiskSummary from './RiskSummary.vue'

const { services, inProject = false } = defineProps<{ services: Service[]; inProject?: boolean }>()
defineSlots<{ actions?(props: { service: Service }): unknown }>()
const production = (s: Service) => !s.running ? '正式環境尚無部署紀錄' : s.running.length ? '正式環境 ' + s.running.join('、') : '正式環境沒有運行中的版本'
</script>

<template>
  <article v-for="service in services" :key="service.id" class="record">
    <div class="row spread">
      <div><RouterLink :to="'/services/' + service.id"><strong>{{ service.name }}</strong></RouterLink>
        <div class="muted">{{ service.team ? '主要團隊 ' + service.team.name : '尚未指定主要團隊' }}<template v-if="!inProject"> · 專案 <RouterLink :to="'/projects/' + service.project.id">{{ service.project.name }}</RouterLink></template></div></div>
      <div class="row tags"><span>{{ service.canManage ? '主要負責' : service.canWork ? '可處理' : '唯讀' }}</span><slot name="actions" :service="service" /></div>
    </div>
    <div class="row tags"><RiskSummary :alerts="service.alerts" :comparison="service.comparison" /><span>{{ production(service) }}</span></div>
    <div class="row links">
      <RouterLink :to="'/services/' + service.id + '/sboms'">軟體清冊</RouterLink>
      <RouterLink :to="'/services/' + service.id + '/deployments'">部署狀態</RouterLink>
      <RouterLink :to="{ path: '/alerts', query: { service: service.id } }">告警</RouterLink>
      <RouterLink :to="{ path: '/assessments', query: { service: service.id } }">風險判定</RouterLink>
    </div>
  </article>
</template>

<style scoped>
.tags { margin-top: .35rem; }
.links { margin-top: .35rem; gap: .3rem 1rem; font-size: .92rem; }
</style>
