<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { usePaged } from './usePaged'
import { useTask } from './useTask'
import { reasonOf, time } from './labels'
import { categories, coverageStates, ingestSources, sbomStates, type Sbom } from './inventory'
import type { Service } from './exposure'
import ServiceTrail from './ServiceTrail.vue'
import ServiceTabs from './ServiceTabs.vue'
import SbomUpload from './SbomUpload.vue'
import { t } from './i18n'

const id = Number(useRoute().params.id)
const session = useSession()
const service = shallowRef<Service>()
const { run, error: serviceError } = useTask()
const { page, items, busy, error, load, more } = usePaged<Sbom>('services/' + id + '/sboms', 10)
onMounted(() => {
  run(async () => { service.value = await session.api('services/' + id) })
  load()
})
</script>

<template>
  <ServiceTrail :project="service?.project" :service="service" :page="{ to: '/services/' + id + '/sboms', name: t('assets.sboms') }" />
  <header class="ds-head"><h1 class="ds-title">{{ t('assets.sboms2', { serviceName: service ? service.name + ' · ' : '' }) }}</h1></header>
  <ServiceTabs :service-id="id" :tokens="service?.canDeploy" />
  <p v-if="serviceError || error" role="alert">{{ serviceError || error }}</p>
  <SbomUpload v-if="service?.canManage" :service-id="id" @imported="load()" />
  <section v-if="service" class="ds-panel">
    <div class="ds-panel-head"><h2>{{ t('assets.sbomHistory') }}</h2><span v-if="page" class="muted">{{ t('assets.sbom2', { total: page.total }) }}</span></div>
    <p v-if="page && !page.total" class="ds-empty">{{ t('assets.noSbomImportedYetSo') }}</p>
    <article v-for="s in items" :key="s.id" class="record">
      <RouterLink :to="'/sboms/' + s.id"><strong>{{ t('assets.buildVersion', { buildName: s.build.name, version: s.build.version }) }}</strong></RouterLink>
      <div class="row tags">
        <span class="ds-status" :data-tone="s.state === 'failed' ? 'danger' : undefined">{{ sbomStates[s.state] }}</span>
        <span v-if="s.effective" class="ds-status">{{ t('assets.current') }}</span>
        <span v-if="s.build.historical" class="ds-status">{{ t('assets.historical') }}</span>
        <span v-if="s.build.ingestSource !== 'manual'" class="ds-status">{{ ingestSources[s.build.ingestSource] ?? s.build.ingestSource }}</span>
        <span v-if="s.build.branch">{{ t('assets.branch', { branch: s.build.branch }) }}</span>
        <span v-if="s.build.commitSha">Commit <code class="mono" :title="s.build.commitSha">{{ s.build.commitSha.slice(0, 8) }}</code></span>
        <span>{{ t('assets.import2', { number: s.number }) }}</span><span>CycloneDX {{ s.specVersion }}</span>
        <span v-if="s.state === 'ready'">{{ t('assets.component3', { components: s.components }) }}</span><span>{{ time(s.createdAt) }}</span>
      </div>
      <p v-if="s.errorCode" class="muted">{{ t('assets.theExistingSbomIsNot', { reasonOf: reasonOf(s.errorCode) }) }}</p>
      <ul v-if="s.state === 'ready'" class="coverage">
        <li v-for="c in s.coverage" :key="c.category" :class="c.state">{{ categories[c.category] }} {{ coverageStates[c.state] }}</li>
      </ul>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">{{ t('common.loadMore') }}</button>
  </section>
</template>

<style scoped>
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; }
.coverage { display: flex; flex-wrap: wrap; gap: .3rem 1rem; margin: .5rem 0 0; padding: 0; list-style: none; font-size: 12px; }
.partial, .unknown { color: light-dark(#7a4d00, var(--ds-warning)); }
</style>
