<script setup lang="ts">
import { computed } from 'vue'
import { states } from './alert'
import type { Overview } from './reading'

const { progress } = defineProps<{ progress: NonNullable<Overview['progress']> }>()
const counts = computed(() => Object.keys(states).filter(s => progress.states[s]).map(s => states[s] + ' ' + progress.states[s]))
</script>

<template>
  <section>
    <h2>修復及部署進度</h2>
    <p>{{ counts.length ? '未結案：' + counts.join('、') : '沒有未結案的告警。' }}</p>
    <article v-for="a in progress.items" :key="a.id" class="record">
      <RouterLink :to="'/alerts/' + a.id"><strong>{{ a.vulnerability.key }} · {{ a.service.name }}</strong></RouterLink>
      <div class="row tags"><span class="tag">{{ states[a.state] }}</span><span>{{ a.environment ? '正式環境 ' + a.environment : '建置版本預警' }}</span>
        <span v-if="a.affected.length">仍受影響 {{ a.affected.join('、') }}</span><span v-else>已無受影響版本</span>
        <span v-if="a.exited.length">已退出 {{ a.exited.join('、') }}</span></div>
    </article>
  </section>
</template>
