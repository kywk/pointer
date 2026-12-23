<script setup lang="ts">
import { shallowRef, useTemplateRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { time } from './labels'
import { urgencies } from './assessment'
import { kinds, standings, states, type AlertDetail } from './alert'
import AlertVersions from './AlertVersions.vue'
import AlertActions from './AlertActions.vue'
import RiskAcceptance from './RiskAcceptance.vue'
import AlertHistory from './AlertHistory.vue'

const route = useRoute()
const session = useSession()
const { run, error } = useTask()
const item = shallowRef<AlertDetail>()
const history = useTemplateRef('history')
async function load() {
  item.value = await session.api('alerts/' + route.params.id)
}
watch(() => route.params.id, () => { item.value = undefined; run(load) }, { immediate: true })
function changed() {
  run(load)
  history.value?.load()
}
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <article v-if="item" :key="item.id">
    <h1>{{ item.vulnerability.key }} · {{ item.service.name }}</h1>
    <div class="row tags">
      <span class="tag" :class="{ alarm: item.urgency === 'immediate' && !item.closedAt }">{{ urgencies[item.urgency] }}</span>
      <span class="tag">{{ states[item.state] }}</span><span v-if="item.kev" class="tag alarm">已遭利用</span>
      <span v-if="item.score !== null">CVSS {{ item.score.toFixed(1) }}</span>
      <span>{{ kinds[item.kind] }}{{ item.environment ? ' ' + item.environment.name : '' }}</span>
      <span>{{ time(item.openedAt) }} 發現</span><span v-if="item.closedAt">{{ time(item.closedAt) }} 結束</span>
      <span>{{ item.assignee ? '負責人 ' + item.assignee.name : '尚無負責人' }}</span>
    </div>
    <p v-if="standings[item.standing] && !item.closedAt" role="status" class="warning">{{ standings[item.standing] }}。</p>
    <p v-if="item.acceptedUntil" role="status">已接受風險至 {{ time(item.acceptedUntil) }}。漏洞仍然存在，到期未修復會重新開啟。</p>
    <p v-if="item.predecessor">此案延續 <RouterLink :to="'/alerts/' + item.predecessor.id">告警 #{{ item.predecessor.id }}</RouterLink>，前案於 {{ time(item.predecessor.closedAt) }} 結束。</p>
    <p v-if="item.successor">後續由 <RouterLink :to="'/alerts/' + item.successor.id">告警 #{{ item.successor.id }}</RouterLink> 追蹤。</p>
    <AlertVersions :alert="item" />
    <AlertActions :alert="item" @changed="changed" />
    <RiskAcceptance :alert="item" @changed="changed" />
    <AlertHistory ref="history" :alert-id="item.id" />
  </article>
</template>
