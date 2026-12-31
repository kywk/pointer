<script setup lang="ts">
import { computed, onMounted, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { messageOf, useTask } from './useTask'
import { time } from './labels'
import { categories, type Sbom } from './inventory'
import { buildText, runningText, type ComparedSbom, type Comparison, type Service } from './exposure'
import ComparedComponents from './ComparedComponents.vue'
import ComparedVulnerabilities from './ComparedVulnerabilities.vue'
import ServiceTrail from './ServiceTrail.vue'
import ServiceTabs from './ServiceTabs.vue'
import { t } from './i18n'

const route = useRoute()
const router = useRouter()
const id = Number(route.params.id)
const session = useSession()
const { run, error: loadError } = useTask()
const service = shallowRef<Service>()
const sboms = shallowRef<Sbom[]>()
const result = shallowRef<Comparison>()
const error = shallowRef('')
// The address keeps the choice, so that a comparison can be passed on.
const from = computed({ get: () => String(route.query.from ?? ''), set: value => { router.replace({ query: { ...route.query, from: value } }) } })
const to = computed({ get: () => String(route.query.to ?? ''), set: value => { router.replace({ query: { ...route.query, to: value } }) } })
const query = computed(() => from.value && to.value && from.value !== to.value ? 'from=' + encodeURIComponent(from.value) + '&to=' + encodeURIComponent(to.value) : '')
const name = (s: Sbom) => t('assets.import', { buildText: buildText(s.build), number: s.number, createdAt: time(s.createdAt), effective: s.effective ? '' : t('assets.superseded') })

onMounted(() => run(async () => {
  service.value = await session.api('services/' + id)
  const ready = (await session.list<Sbom>('services/' + id + '/sboms')).filter(s => s.state === 'ready')
  const current = ready.filter(s => s.effective)
  const query = { to: to.value || String(current[0]?.id ?? ''), from: from.value || String(current.find(s => String(s.id) !== (to.value || String(current[0]?.id)))?.id ?? '') }
  if (ready.length > 1) await router.replace({ query })
  sboms.value = ready
}))
let latest = 0
watch(query, async value => {
  const turn = ++latest
  error.value = ''
  if (!value) { result.value = undefined; return }
  try {
    const next = await session.api<Comparison>('services/' + id + '/comparison?' + value)
    if (turn === latest) result.value = next
  } catch (e) {
    if (turn === latest) { result.value = undefined; error.value = messageOf(e) }
  }
}, { immediate: true })

function notes(s: ComparedSbom) {
  const list = []
  if (s.missing.length) list.push(t('assets.notListedSoThisDoes', { list: s.missing.map(c => categories[c]).join(t('common.separator')) }))
  if (s.judged === 'none') list.push(t('assets.vulnerabilityMatchingHasNotFinished'))
  if (s.judged === 'frozen') list.push(t('assets.replacedByANewerImport'))
  return list
}
</script>

<template>
  <ServiceTrail :project="service?.project" :service="service" :page="{ to: route.fullPath, name: t('assets.compareSBOMs') }" />
  <header class="ds-head"><h1 class="ds-title">{{ t('assets.compareSBOMs2', { serviceName: service ? service.name + ' · ' : '' }) }}</h1></header>
  <ServiceTabs :service-id="id" :tokens="service?.canDeploy" />
  <p v-if="loadError || error" role="alert">{{ loadError || error }}</p>
  <p v-if="sboms && sboms.length < 2">{{ t('assets.atLeastTwoImportedSBOMs') }}</p>
  <section v-else-if="sboms" class="ds-panel">
    <form class="ds-toolbar filters" @submit.prevent>
      <label>{{ t('assets.baseline2') }}<select v-model="from"><option v-for="s in sboms" :key="s.id" :value="String(s.id)">{{ name(s) }}</option></select></label>
      <label>{{ t('assets.compareWith') }}<select v-model="to"><option v-for="s in sboms" :key="s.id" :value="String(s.id)">{{ name(s) }}</option></select></label>
    </form>
    <p v-if="from === to">{{ t('assets.selectTwoDifferentSBOMs') }}</p>
  </section>
  <template v-if="result">
    <section class="ds-panel">
      <h2>{{ t('assets.summary') }}</h2>
      <div class="grid">
        <div v-for="(s, i) in [result.from, result.to]" :key="s.sbomId">
          <h3>{{ i ? t('assets.compared2') : t('assets.baseline2') }}</h3>
          <RouterLink :to="'/sboms/' + s.sbomId">{{ buildText(s.build) }}</RouterLink>
          <div class="muted">{{ t('assets.component', { components: s.components, list: s.running.map(runningText).join(t('common.separator')) || t('assets.noDeploymentRecordShowsIt') }) }}</div>
          <p v-for="n in notes(s)" :key="n" class="note">{{ n }}</p>
        </div>
      </div>
      <dl class="grid">
        <div><dt>{{ t('assets.vulnerabilities') }}</dt><dd>{{ t('assets.newFixedRemaining', { introduced: result.vulnerabilities.introduced, fixed: result.vulnerabilities.fixed, remaining: result.vulnerabilities.remaining }) }}<template v-if="result.vulnerabilities.unclear">{{ t('assets.undetermined', { unclear: result.vulnerabilities.unclear }) }}</template></dd></div>
        <div><dt>{{ t('assets.components') }}</dt><dd>{{ t('assets.changedAddedRemovedUnchanged', { changed: result.components.changed, added: result.components.added, removed: result.components.removed, unchanged: result.components.unchanged }) }}</dd></div>
      </dl>
    </section>
    <ComparedVulnerabilities :key="'v' + query" :service-id="id" :query="query" :production="result.production" />
    <ComparedComponents :key="'c' + query" :service-id="id" :query="query" />
  </template>
</template>

<style scoped>
h3 { font-size: 15px; margin: 1rem 0 .3rem; }
.note { margin: .3rem 0 0; color: light-dark(#7a4d00, var(--ds-warning)); }
dl { margin: 1.2rem 0 0; }
.filters label { flex-basis: 18rem; }
</style>
