<script setup lang="ts">
import { computed, shallowRef } from 'vue'
import type { Coverage } from './inventory'
import DependencyLevel from './DependencyLevel.vue'
import { t } from './i18n'

const { sbomId, coverage } = defineProps<{ sbomId: number; coverage: Coverage[] }>()
const risk = shallowRef(false)
const direct = computed(() => coverage.find(c => c.category === 'direct')?.count ?? 0)
const unlinked = computed(() => coverage.find(c => c.category === 'unlinked')?.count ?? 0)
</script>

<template>
  <section class="ds-panel">
    <h2>{{ t('assets.dependencies') }}</h2>
    <p v-if="!direct">{{ t('assets.dependencyDataIsIncompleteTheSbomDoes') }}</p>
    <template v-else>
      <label class="check ds-check"><input v-model="risk" type="checkbox" /> {{ t('assets.onlyBranchesThatLeadTo') }}</label>
      <DependencyLevel :key="String(risk)" :sbom-id="sbomId" :risk="risk" />
    </template>
    <p v-if="unlinked" class="muted">{{ t('assets.moreComponentIsNotLinked', { count: unlinked }) }}</p>
  </section>
</template>

<style scoped>
.check { margin: .8rem 0 .4rem; }
</style>
