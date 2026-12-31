<script setup lang="ts">
import { watch } from 'vue'
import { useRoute } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import type { Software } from './exposure'
import SeverityBadge from './SeverityBadge.vue'
import { t } from './i18n'

const route = useRoute()
const { page, items, busy, load, more, status } = usePaged<Software>('components')
const { form, apply: search } = useFilters(['q', 'risk'])
watch(() => route.query, () => load({ ...form }), { immediate: true })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('assets.components') }}</h1></header>
  <search><form class="ds-toolbar filters" @submit.prevent="search">
    <label>{{ t('assets.componentNameOrPackageCoordinates') }}<input v-model.trim="form.q" type="search" autocorrect="off" spellcheck="false" /></label>
    <label class="check ds-check"><input v-model="form.risk" type="checkbox" true-value="1" false-value="" /> {{ t('assets.onlyComponentsWithVulnerabilities') }}</label>
    <button :disabled="busy">{{ t('common.filter') }}</button>
  </form></search>
  <section class="ds-panel">
    <p class="muted">{{ t('assets.componentsFromTheCurrentSbom') }}</p>
    <ListStatus v-bind="status" unit="components" />
    <p v-if="page && !page.total" class="ds-empty">{{ t('assets.noMatchingComponentsServicesWithout') }}</p>
    <article v-for="c in items" :key="c.id" class="record">
      <RouterLink :to="'/components/' + c.id"><strong>{{ c.name }}</strong></RouterLink>
      <div class="row tags"><SeverityBadge v-if="c.confirmed" :score="c.score" :kev="c.kev" :prefix="t('assets.vulnerability2', { confirmed: c.confirmed, detail: c.score === null ? '' : t('assets.highest') })" />
        <span v-if="c.suspected" class="ds-status">{{ t('assets.suspected3', { suspected: c.suspected }) }}</span><span>{{ t('assets.service', { services: c.services }) }}</span>
        <span>{{ t('assets.version3', { list: c.sample.map(v => v || t('assets.notStated')).join(t('common.separator')), versions: c.versions > c.sample.length ? t('assets.andMoreVersions', { versions: c.versions }) : '' }) }}</span><span>{{ c.package ?? t('assets.noPackageCoordinates') }}</span></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>
