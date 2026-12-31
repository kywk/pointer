<script setup lang="ts">
import { computed } from 'vue'
import { states } from './alert'
import type { Overview } from './reading'
import { t } from './i18n'

const { progress } = defineProps<{ progress: NonNullable<Overview['progress']> }>()
const colors = [
  'light-dark(#d54b50, #f2705c)', 'light-dark(#e99b37, #e9b04a)', 'light-dark(#a84246, #c3a2f0)',
  'light-dark(#2ba798, #3fbdad)', 'light-dark(#6950ad, #8793f0)', 'light-dark(#326894, #6ea8dc)',
]
const counts = computed(() => Object.keys(states).map((key, index) => ({
  key, name: states[key], count: progress.states[key] ?? 0, color: colors[index] ?? 'light-dark(#58677a, var(--ds-dark-field))',
})).filter(item => item.count > 0))
const total = computed(() => counts.value.reduce((sum, item) => sum + item.count, 0))
const ring = computed(() => {
  let end = 0
  return counts.value.map(item => {
    const start = end
    end += item.count / total.value * 100
    return item.color + ' ' + start + '% ' + end + '%'
  }).join(', ')
})
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('overview.fixAndDeploymentProgress') }}</h2>
    <div v-if="total" class="summary">
      <div class="ring" :style="{ background: 'conic-gradient(' + ring + ')' }">
        <div><strong>{{ total }}</strong>{{ t('overview.open2') }}</div>
      </div>
      <dl>
        <div v-for="item in counts" :key="item.key">
          <dt><i :style="{ background: item.color }" />{{ item.name }}</dt><dd>{{ item.count }}</dd>
        </div>
      </dl>
    </div>
    <p v-else>{{ t('overview.thereAreNoOpenAlerts2') }}</p>
    <article v-for="a in progress.items" :key="a.id" class="record">
      <RouterLink :to="'/alerts/' + a.id"><strong>{{ a.vulnerability.key }} · {{ a.service.name }}</strong></RouterLink>
      <div class="row tags"><span class="ds-status">{{ states[a.state] }}</span><span>{{ a.environment ? t('overview.production', { environment: a.environment }) : t('common.buildWarning') }}</span>
        <span v-if="a.affected.length">{{ t('overview.stillAffected', { list: a.affected.join(t('common.separator')) }) }}</span><span v-else>{{ t('overview.noAffectedVersionsLeft') }}</span>
        <span v-if="a.exited.length">{{ t('overview.retired', { list: a.exited.join(t('common.separator')) }) }}</span></div>
    </article>
  </section>
</template>

<style scoped>
.summary { display: flex; flex-wrap: wrap; align-items: center; justify-content: center; gap: 20px; margin: 20px 0; }
.ring { width: 144px; height: 144px; border-radius: 50%; padding: 16px; }
.ring div { display: grid; place-content: center; text-align: center; height: 100%; background: light-dark(white, var(--ds-dark-surface)); border-radius: 50%; }
.ring strong { font-size: 24px; }
dl { flex: 1 0 132px; margin: 0; }
dl div { display: flex; justify-content: space-between; padding-block: 6px; }
dt { font-size: 14px; }
dd { font-weight: 700; }
i { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; }
</style>
