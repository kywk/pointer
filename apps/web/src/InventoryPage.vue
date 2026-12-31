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
  <ServiceTrail :project="service?.project" :service="service" :page="{ to: '/services/' + id + '/sboms', name: '軟體清冊' }" />
  <header class="ds-head"><h1 class="ds-title">{{ service ? service.name + ' · ' : '' }}軟體清冊</h1></header>
  <ServiceTabs :service-id="id" :tokens="service?.canDeploy" />
  <p v-if="serviceError || error" role="alert">{{ serviceError || error }}</p>
  <SbomUpload v-if="service?.canManage" :service-id="id" @imported="load()" />
  <section v-if="service" class="ds-panel">
    <div class="ds-panel-head"><h2>歷次清冊</h2><span v-if="page" class="muted">共 {{ page.total }} 份</span></div>
    <p v-if="page && !page.total" class="ds-empty">尚未匯入清冊，公司風險尚未評估。</p>
    <article v-for="s in items" :key="s.id" class="record">
      <RouterLink :to="'/sboms/' + s.id"><strong>建置 {{ s.build.name }} · 版本 {{ s.build.version }}</strong></RouterLink>
      <div class="row tags">
        <span class="ds-status" :data-tone="s.state === 'failed' ? 'danger' : undefined">{{ sbomStates[s.state] }}</span>
        <span v-if="s.effective" class="ds-status">目前有效</span>
        <span v-if="s.build.historical" class="ds-status">歷史補登</span>
        <span v-if="s.build.ingestSource !== 'manual'" class="ds-status">{{ ingestSources[s.build.ingestSource] ?? s.build.ingestSource }}</span>
        <span v-if="s.build.branch">分支 {{ s.build.branch }}</span>
        <span v-if="s.build.commitSha">Commit <code class="mono" :title="s.build.commitSha">{{ s.build.commitSha.slice(0, 8) }}</code></span>
        <span>第 {{ s.number }} 次匯入</span><span>CycloneDX {{ s.specVersion }}</span>
        <span v-if="s.state === 'ready'">{{ s.components }} 個元件</span><span>{{ time(s.createdAt) }}</span>
      </div>
      <p v-if="s.errorCode" class="muted">{{ reasonOf(s.errorCode) }}，原有清冊不受影響。</p>
      <ul v-if="s.state === 'ready'" class="coverage">
        <li v-for="c in s.coverage" :key="c.category" :class="c.state">{{ categories[c.category] }} {{ coverageStates[c.state] }}</li>
      </ul>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; }
.coverage { display: flex; flex-wrap: wrap; gap: .3rem 1rem; margin: .5rem 0 0; padding: 0; list-style: none; font-size: 12px; }
.partial, .unknown { color: light-dark(#7a4d00, var(--ds-warning)); }
</style>
