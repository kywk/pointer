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
const { run, error, busy } = useTask()
const trend = shallowRef<Trend>()
const load = () => run(async () => { trend.value = await session.api('services/' + serviceId + '/trend') })
onMounted(load)
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('assets.riskTrend') }}</h2>
    <p v-if="busy" role="status">{{ t('ui.loading') }}</p>
    <div v-else-if="error" class="row" role="alert">
      <span>{{ error }}</span>
      <button type="button" class="quiet" @click="load">{{ t('ui.retry') }}</button>
    </div>
    <template v-if="trend">
      <p v-if="!trend.builds.length">{{ t('assets.noSbomHasBeenMatched') }}</p>
      <template v-else>
        <p class="muted">{{ t('assets.allBuildsAreAssessedWith') }}</p>
        <BuildRiskChart :builds="trend.builds" />
        <AlertTrendChart v-if="trend.weeks.length" :weeks="trend.weeks" />
        <p v-else>{{ t('assets.noWeeklyData') }}</p>
      </template>
    </template>
  </section>
</template>
