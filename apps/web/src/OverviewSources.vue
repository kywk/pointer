<script setup lang="ts">
import { time } from './labels'
import type { Overview } from './reading'

const { sources } = defineProps<{ sources: Overview['sources'] }>()
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>情資來源狀態</h2><RouterLink to="/sources">查看來源</RouterLink></div>
    <p v-if="sources.offline">離線情資包來源：{{ sources.offline }} 個，最近匯入 {{ time(sources.imported) }}，連網主機最早的讀取時間為 {{ time(sources.collected) }}。<RouterLink to="/imports">查看離線匯入</RouterLink></p>
    <p v-if="!sources.enabled && !sources.offline">尚未啟用任何來源，目前沒有自動更新的情資。</p>
    <p v-if="sources.enabled">啟用 {{ sources.enabled }} 個，{{ sources.overdue.length }} 個逾期，{{ sources.failing }} 個最近一次更新失敗。最近成功更新 {{ time(sources.latest) }}。</p>
  </section>
</template>
