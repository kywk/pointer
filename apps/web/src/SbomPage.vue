<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { reasonOf, time } from './labels'
import type { Assessment } from './assessment'
import { categories, coverageStates, gapText, ingestSources, importLabel, sourceProviders, type Sbom } from './inventory'
import type { Service } from './exposure'
import BuildRetirement from './BuildRetirement.vue'
import ComponentList from './ComponentList.vue'
import DependencyTree from './DependencyTree.vue'
import ServiceTrail from './ServiceTrail.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

const route = useRoute()
const session = useSession()
const { run, error } = useTask()
const sbom = shallowRef<Sbom>()
const service = shallowRef<Service>()
const unlisted = shallowRef<Page<Assessment>>()
const hasSourceCoordinates = computed(() => {
  const b = sbom.value?.build
  return Boolean(b && (b.repoUrl || b.commitSha || b.branch || b.sourceProvider))
})
function load() {
  unlisted.value = undefined
  return run(async () => {
    const loaded = await session.api<Sbom>('sboms/' + route.params.id)
    // The trail names the project, which only the service knows.
    try {
      service.value = await session.api<Service>('services/' + loaded.service.id)
    } finally {
      sbom.value = loaded
    }
    if (loaded.state === 'ready' && loaded.unlistedUnknown > 0) {
      unlisted.value = await session.api<Page<Assessment>>('assessments?sbom=' + loaded.id + '&verdict=undetermined&reason=unlisted_version&limit=50')
    }
  })
}
watch(() => route.params.id, () => { sbom.value = undefined; load() }, { immediate: true })
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!sbom" class="ds-panel"><SkeletonBlock :rows="8" /></section>
  <template v-if="sbom">
    <ServiceTrail :project="service?.project" :service="sbom.service" :page="{ to: '/sboms/' + sbom.id, name: t('assets.build3', { buildName: sbom.build.name }) }" />
    <header class="ds-head"><h1 class="ds-title">{{ t('assets.build4', { serviceName: sbom.service.name, buildName: sbom.build.name }) }}</h1>
      <div class="row tags">
        <span class="ds-status">{{ importLabel(sbom) }}</span><span v-if="sbom.effective" class="ds-status">{{ t('assets.current') }}</span>
        <span v-if="sbom.build.historical" class="ds-status">{{ t('assets.historical') }}</span>
        <span class="ds-status">{{ ingestSources[sbom.build.ingestSource] ?? sbom.build.ingestSource }}</span>
        <span v-if="sbom.build.branch">{{ t('assets.branch', { branch: sbom.build.branch }) }}</span>
        <span v-if="sbom.build.commitSha">Commit <code class="mono" :title="sbom.build.commitSha">{{ sbom.build.commitSha.slice(0, 12) }}</code></span>
        <span>{{ t('assets.version5', { version: sbom.build.version }) }}</span><span>{{ t('assets.import2', { number: sbom.number }) }}</span><span>CycloneDX {{ sbom.specVersion }}</span>
        <span>{{ time(sbom.createdAt) }}</span><span>{{ t('assets.digest') }} <code class="mono">{{ sbom.digest.slice(0, 12) }}</code></span>
        <RouterLink :to="'/services/' + sbom.service.id + '/sboms'">{{ t('assets.sbomHistory') }}</RouterLink>
        <RouterLink v-if="sbom.effective" :to="{ path: '/assessments', query: { sbom: sbom.id } }">{{ t('assets.assessments') }}</RouterLink>
        <RouterLink v-if="sbom.state === 'ready'" :to="{ path: '/services/' + sbom.service.id + '/comparison', query: { to: sbom.id } }">{{ t('assets.compareWithAnotherSbom') }}</RouterLink>
      </div>
    </header>
    <p v-if="sbom.errorCode" role="alert">{{ t('assets.importFailed', { reasonOf: reasonOf(sbom.errorCode) }) }}</p>
    <section class="ds-panel">
      <h2>{{ t('assets.sourceCoordinates') }}</h2>
      <dl v-if="hasSourceCoordinates" class="coords">
        <dt>{{ t('assets.importMethod') }}</dt><dd>{{ ingestSources[sbom.build.ingestSource] ?? sbom.build.ingestSource }}</dd>
        <template v-if="sbom.build.sourceProvider"><dt>{{ t('assets.sourcePlatform') }}</dt><dd>{{ sourceProviders[sbom.build.sourceProvider] ?? sbom.build.sourceProvider }}</dd></template>
        <template v-if="sbom.build.repoUrl"><dt>{{ t('assets.repositoryUrl') }}</dt><dd><code class="mono">{{ sbom.build.repoUrl }}</code></dd></template>
        <template v-if="sbom.build.branch"><dt>{{ t('assets.branch2') }}</dt><dd><code class="mono">{{ sbom.build.branch }}</code></dd></template>
        <dt>{{ t('assets.artifact') }}</dt>
        <dd><code class="mono">{{ sbom.build.artifactType }} {{ sbom.build.artifactDigest ?? sbom.build.imageDigest ?? t('assets.unknown') }}</code></dd>
        <template v-if="sbom.build.commitSha"><dt>Commit SHA</dt><dd><code class="mono">{{ sbom.build.commitSha }}</code></dd></template>
      </dl>
      <p v-else class="muted">{{ t('assets.noSourceCoordinatesLinkedSo') }}</p>
    </section>
    <template v-if="sbom.state === 'ready'">
      <section class="ds-panel">
        <h2>{{ t('assets.coverage') }}</h2>
        <div class="scroll" tabindex="0" role="region" :aria-label="t('assets.coverage')">
          <table><thead><tr><th>{{ t('assets.category') }}</th><th>{{ t('assets.status') }}</th><th>{{ t('assets.components2') }}</th><th>{{ t('assets.dataGaps') }}</th></tr></thead>
            <tbody><tr v-for="c in sbom.coverage" :key="c.category">
              <th scope="row">{{ categories[c.category] }}</th><td>{{ coverageStates[c.state] }}</td><td>{{ c.count }}</td>
              <td>{{ c.gaps.map(gapText).join(t('common.separator')) || t('assets.none') }}</td></tr></tbody></table>
        </div>
        <div v-if="sbom.unlistedUnknown" class="unlisted">
          <h3>{{ t('assets.versionsNotCoveredByAdvisories', { unlistedUnknown: sbom.unlistedUnknown }) }}</h3>
          <p class="muted">{{ t('assets.theseComponentVersionsAreOutside') }}</p>
          <ul v-if="unlisted?.items.length">
            <li v-for="a in unlisted.items" :key="a.id">
              <RouterLink :to="'/assessments/' + a.id">{{ a.vulnerability?.key }} · {{ a.component ? a.component.name + ' ' + (a.component.version || t('common.noVersion')) : categories[a.category] }}</RouterLink>
              <span class="ds-status gap">{{ t('common.versionRangeUnclearUnknown') }}</span>
            </li>
          </ul>
          <p v-if="unlisted && unlisted.total > unlisted.items.length" class="muted">{{ t('assets.showingTheFirstOf', { items: unlisted.items.length, total: unlisted.total }) }}</p>
          <p><RouterLink :to="{ path: '/assessments', query: { sbom: sbom.id, verdict: 'undetermined' } }">{{ t('assets.viewAllUnknownAssessments') }}</RouterLink></p>
        </div>
      </section>
      <DependencyTree :key="sbom.id" :sbom-id="sbom.id" :coverage="sbom.coverage" />
      <ComponentList :key="sbom.id" :sbom-id="sbom.id" />
    </template>
    <BuildRetirement :key="sbom.build.rowVersion" :build="sbom.build" :allowed="!!service?.canDeploy" @saved="load" />
  </template>
</template>

<style scoped>
.coords { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .35rem 1rem; margin: .6rem 0 0; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.unlisted { margin-top: 1rem; padding-top: .8rem; border-top: 1px solid var(--rule); }
.unlisted h3 { font-size: 15px; margin: 0 0 .35rem; }
.unlisted ul { margin: .4rem 0; padding-left: 1.2rem; }
.unlisted li { margin: .3rem 0; }
.gap { margin-left: .5rem; }
</style>
