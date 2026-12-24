<script setup lang="ts">
import { time } from './labels'
import type { Overview } from './reading'

const { sources } = defineProps<{ sources: Overview['sources'] }>()
</script>

<template>
  <section>
    <div class="row spread"><h2>情資來源狀態</h2><RouterLink to="/sources">查看來源</RouterLink></div>
    <p v-if="sources.offline">{{ sources.offline }} 個來源由離線情資包更新。最近匯入 {{ time(sources.imported) }}，連網主機最早的讀取時間為 {{ time(sources.collected) }}。<RouterLink to="/imports">查看離線匯入</RouterLink></p>
    <p v-if="!sources.enabled && !sources.offline">尚未啟用任何來源，目前沒有自動更新的情資。</p>
    <p v-if="sources.enabled">啟用 {{ sources.enabled }} 個，{{ sources.overdue.length }} 個逾期，{{ sources.failing }} 個最近一次更新失敗。最近成功更新 {{ time(sources.latest) }}。</p>
    <ul v-if="sources.overdue.length"><li v-for="s in sources.overdue" :key="s.id">{{ s.name }} 上次成功 {{ time(s.lastSuccess) }}<template v-if="s.failures">，連續失敗 {{ s.failures }} 次</template></li></ul>
  </section>
</template>
