<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import type { Trend } from './exposure'
import AlertTrendChart from './AlertTrendChart.vue'
import BuildRiskChart from './BuildRiskChart.vue'

const { serviceId } = defineProps<{ serviceId: number }>()
const session = useSession()
const { run, error } = useTask()
const trend = shallowRef<Trend>()
onMounted(() => run(async () => { trend.value = await session.api('services/' + serviceId + '/trend') }))
</script>

<template>
  <section class="ds-panel">
    <h2>風險趨勢</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="trend">
      <p v-if="!trend.builds.length">尚無完成比對的清冊，風險尚未評估，無法顯示趨勢。</p>
      <template v-else>
        <p class="muted">所有建置都以目前的情資判定，因此新公布的漏洞也會出現在舊建置。最多顯示最近 12 個建置。</p>
        <BuildRiskChart :builds="trend.builds" />
        <AlertTrendChart :weeks="trend.weeks" />
      </template>
    </template>
  </section>
</template>
