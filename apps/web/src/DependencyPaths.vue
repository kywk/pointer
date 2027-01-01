<script setup lang="ts">
import type { Step } from './inventory'
import { t } from './i18n'

defineProps<{ paths: Step[][]; parents: number; component: { name: string; version: string; category: string } }>()
</script>

<template>
  <p v-if="component.category === 'subject'">{{ t('assets.thisIsTheApplicationThe') }}</p>
  <p v-else-if="!paths.length">{{ t('assets.dependencyDataIsIncompleteThe') }}</p>
  <template v-else>
    <ul class="paths">
      <li v-for="path in paths" :key="path.at(-1)!.id">
        <template v-for="step in path" :key="step.id">{{ step.name }} {{ step.version }} → </template><strong>{{ component.name }} {{ component.version }}</strong>
      </li>
    </ul>
    <small v-if="parents > paths.length">{{ t('assets.introducedByPackageShowingThe', { parents: t('assets.introducedByPackage', { count: parents }), count: paths.length }) }}</small>
  </template>
</template>

<style scoped>
.paths { margin: .6rem 0 0; padding-left: 1.2rem; overflow-wrap: anywhere; }
</style>
