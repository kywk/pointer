<script setup lang="ts">
import type { Page } from './session'
import type { Impact } from './exposure'
import ServiceImpact from './ServiceImpact.vue'
import { t } from './i18n'

// The only part of a vulnerability that differs between readers.
const { vulnerability, page, items, busy, error, more } = defineProps<{
  vulnerability: string
  page?: Page<Impact>
  items: Impact[]
  busy: boolean
  error: string
  more: () => unknown
  reload?: () => unknown
}>()
</script>

<template>
  <section class="ds-panel" aria-labelledby="company-impact-title">
    <div class="ds-panel-head">
      <h3 id="company-impact-title">{{ t('intelligence.internalImpact') }}</h3>
      <RouterLink :to="{ path: '/assessments', query: { q: vulnerability } }">{{ t('intelligence.allAssessments') }}</RouterLink>
    </div>
    <p v-if="error && !page" class="muted">{{ t('intelligence.impactDataCouldNotBe') }}</p>
    <template v-if="page">
      <p v-if="!page.total">{{ t('intelligence.noneOfTheServicesYou') }}</p>
      <p v-else class="muted">{{ t('intelligence.serviceYouCanViewMatches', { count: page.total }) }}</p>
      <ServiceImpact v-for="i in items" :key="i.service.id" :impact="i" />
      <button v-if="page.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('intelligence.loadMoreServices') }}</button>
    </template>
  </section>
</template>

<style scoped>
h3 {
  font-size: 15px;
  margin: 0;
}
</style>
