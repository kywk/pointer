<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { verdicts } from './assessment'
import { vulnerabilityPath } from './reading'
import type { SoftwareDetail } from './exposure'
import ComponentOccurrences from './ComponentOccurrences.vue'
import SeverityBadge from './SeverityBadge.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import { t } from './i18n'

const id = Number(useRoute().params.id)
const session = useSession()
const { run, error } = useTask()
const item = shallowRef<SoftwareDetail>()
onMounted(() => run(async () => { item.value = await session.api('components/' + id) }))
const version = (v: string) => v || t('common.noVersion')
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!item" class="ds-panel"><SkeletonBlock :rows="8" /></section>
  <template v-if="item">
    <header class="ds-head"><h1 class="ds-title">{{ item.name }}</h1>
      <div class="row tags"><span>{{ item.package ?? t('assets.noPackageCoordinatesSoIt') }}</span><span>{{ t('assets.service', { services: item.services }) }}</span><span>{{ t('assets.version', { versions: item.versions }) }}</span></div>
    </header>
    <section class="ds-panel">
      <h2>{{ t('assets.version2') }}</h2>
      <div class="scroll" tabindex="0" role="region" :aria-label="t('assets.version2')">
        <table><thead><tr><th>{{ t('assets.version2') }}</th><th>{{ t('assets.production') }}</th><th>{{ t('assets.services') }}</th><th>{{ t('assets.builds') }}</th><th>{{ t('assets.vulnerabilities') }}</th></tr></thead>
          <tbody><tr v-for="r in item.releases" :key="r.version"><th scope="row">{{ version(r.version) }}</th><td>{{ r.production ? t('assets.runningInService', { production: r.production }) : t('assets.noRunningRecord') }}</td><td>{{ r.services }}</td><td>{{ r.builds }}</td>
            <td>{{ t('assets.confirmed', { confirmed: r.confirmed, suspected: r.suspected ? t('assets.suspected2', { suspected: r.suspected }) : '' }) }}</td></tr></tbody></table>
      </div>
      <p v-if="item.versions > item.releases.length" class="muted">{{ t('assets.showingOfVersions', { releases: item.releases.length, versions: item.versions }) }}</p>
    </section>
    <section class="ds-panel">
      <h2>{{ t('assets.vulnerabilities') }}</h2>
      <p v-if="!item.vulnerabilities.length">{{ t('assets.currentIntelDoesNotMatch', { package: item.package ? '' : t('assets.theComponentHasNoPackage') }) }}</p>
      <article v-for="v in item.vulnerabilities" :key="v.key" class="record">
        <RouterLink :to="vulnerabilityPath(v.key)"><strong>{{ v.key }}</strong></RouterLink><span v-if="v.title && !v.title.startsWith(v.key)" class="title">{{ v.title }}</span>
        <div class="row tags"><SeverityBadge :score="v.score" :kev="v.kev" /><span class="ds-status" :data-tone="v.verdict === 'confirmed' ? 'danger' : undefined">{{ verdicts[v.verdict] }}</span>
          <span>{{ t('assets.affectedVersions', { list: v.versions.map(version).join(t('common.separator')) }) }}</span><span>{{ t('assets.service', { services: v.services }) }}</span></div>
      </article>
    </section>
    <ComponentOccurrences :id="id" :name="item.name" :versions="item.releases.map(r => r.version)" />
  </template>
</template>

<style scoped>
.title { margin-left: .5rem; }
</style>
