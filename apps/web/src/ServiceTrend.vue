<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import type { Trend } from './exposure'
import AlertTrendChart from './AlertTrendChart.vue'
import BuildRiskChart from './BuildRiskChart.vue'
import { t } from './i18n'

const { serviceId } = defineProps<{ serviceId: number }>()
const session = useSession()
const { run, error } = useTask()
const trend = shallowRef<Trend>()
onMounted(() => run(async () => { trend.value = await session.api('services/' + serviceId + '/trend') }))
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('assets.riskTrend') }}</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <template v-if="trend">
      <p v-if="!trend.builds.length">{{ t('assets.noSbomHasBeenMatched') }}</p>
      <template v-else>
        <p class="muted">{{ t('assets.allBuildsAreAssessedWith') }}</p>
        <BuildRiskChart :builds="trend.builds" />
        <AlertTrendChart :weeks="trend.weeks" />
      </template>
    </template>
  </section>
</template>
