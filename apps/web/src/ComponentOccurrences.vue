<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { categories } from './inventory'
import { buildText, pathText, runningText, type Occurrence } from './exposure'
import { t } from './i18n'

const { id, name, versions } = defineProps<{ id: number; name: string; versions: string[] }>()
const session = useSession()
const { run, busy, error } = useTask()
const page = shallowRef<Page<Occurrence>>()
const all = '*' // An empty version is a real choice here.
const version = shallowRef(all)
function load(more = false) {
  return run(async () => {
    const params = new URLSearchParams({ limit: '20' })
    if (version.value !== all) params.set('version', version.value)
    if (more) params.set('cursor', page.value!.nextCursor!)
    const next = await session.api<Page<Occurrence>>('components/' + id + '/occurrences?' + params)
    page.value = more ? { ...next, items: [...page.value!.items, ...next.items] } : next
  })
}
onMounted(() => load())
</script>

<template>
  <section class="ds-panel">
    <div class="ds-panel-head"><h2>{{ t('assets.whereItIsUsed') }}</h2>
      <label class="pick">{{ t('assets.version2') }}<select v-model="version" :disabled="busy" @change="load()"><option :value="all">{{ t('common.all') }}</option><option v-for="v in versions" :key="v" :value="v">{{ v || t('common.noVersion') }}</option></select></label></div>
    <p v-if="error" role="alert">{{ error }}</p>
    <article v-for="o in page?.items" :key="o.id" class="record">
      <RouterLink :to="'/services/' + o.service.id"><strong>{{ o.service.name }}</strong></RouterLink>
      <div class="row tags"><span class="ds-status" :data-tone="o.risk.confirmed ? 'danger' : undefined">{{ o.version || t('common.noVersion') }}{{ o.risk.confirmed ? t('assets.vulnerability', { confirmed: o.risk.confirmed }) : '' }}</span>
        <RouterLink :to="'/sboms/' + o.sbomId">{{ buildText(o.build) }}</RouterLink><span>{{ categories[o.category] }}</span><span>{{ o.running.map(runningText).join(t('common.separator')) || t('assets.noDeploymentRecordShowsIt') }}</span></div>
      <div class="path">{{ o.path ? pathText(o.path, { name, version: o.version }) : t('assets.dependencyDataIsIncompleteThe') }}<small v-if="o.parents > 1">{{ t('assets.introducedByPackage', { parents: o.parents }) }}</small></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="load(true)">{{ t('common.loadMore') }}</button>
  </section>
</template>

<style scoped>
.pick { display: flex; align-items: center; gap: .6rem; }
.pick select { width: 180px; margin: 0; }
.path { margin-top: .3rem; overflow-wrap: anywhere; }
.path small { margin-left: .5rem; }
</style>
