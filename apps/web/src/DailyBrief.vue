<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { dayName, type DailyDigest } from './digest'
import { t } from './i18n'

const session = useSession()
const latest = shallowRef<DailyDigest>()
onMounted(async () => {
  try {
    const item = (await session.api<Page<DailyDigest>>('digests?limit=1')).items[0]
    // An old overview would pass for today's news.
    if (item && Date.now() - Date.parse(item.createdAt) < 36 * 3600000) latest.value = item
  } catch { /* The home page works without it. */ }
})
</script>

<template>
  <section v-if="latest" class="ds-panel">
    <div class="ds-panel-head"><div class="row name"><h2>{{ t('intelligence.dailyPublicIntel') }}</h2><span class="ds-status">{{ t('intelligence.aiGenerated') }}</span></div><RouterLink :to="'/daily/' + latest.id">{{ t('intelligence.viewTopicsAndSources') }}</RouterLink></div>
    <p class="muted">{{ dayName(latest.day) }}</p>
    <p><strong>{{ latest.title }}</strong></p>
    <p class="text">{{ latest.summary }}</p>
  </section>
</template>

<style scoped>
.name { gap: .7rem; }
.text { white-space: pre-line; overflow-wrap: anywhere; max-width: 75ch; }
</style>
