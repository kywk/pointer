<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { reasonOf, time } from './labels'
import type { Assessment } from './assessment'
import { categories, coverageStates, gapText, sbomStates, type Sbom } from './inventory'
import type { Service } from './exposure'
import BuildRetirement from './BuildRetirement.vue'
import ComponentList from './ComponentList.vue'
import DependencyTree from './DependencyTree.vue'
import ServiceTrail from './ServiceTrail.vue'

const route = useRoute()
const session = useSession()
const { run, error } = useTask()
const sbom = shallowRef<Sbom>()
const service = shallowRef<Service>()
const unlisted = shallowRef<Page<Assessment>>()
function load() {
  unlisted.value = undefined
  return run(async () => {
    const loaded = await session.api<Sbom>('sboms/' + route.params.id)
    sbom.value = loaded
    const [svc, items] = await Promise.all([
      session.api<Service>('services/' + loaded.service.id),
      loaded.state === 'ready' && loaded.unlistedUnknown > 0
        ? session.api<Page<Assessment>>('assessments?sbom=' + loaded.id + '&verdict=undetermined&reason=unlisted_version&limit=50')
        : Promise.resolve(undefined),
    ])
    service.value = svc
    unlisted.value = items
  })
}
watch(() => route.params.id, () => { sbom.value = undefined; load() }, { immediate: true })
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <template v-if="sbom">
    <ServiceTrail :project="service?.project" :service="sbom.service" :page="{ to: '/sboms/' + sbom.id, name: '建置 ' + sbom.build.name }" />
    <h1>{{ sbom.service.name }} · 建置 {{ sbom.build.name }}</h1>
    <div class="row tags">
      <span class="tag">{{ sbomStates[sbom.state] }}</span><span v-if="sbom.effective" class="tag">目前有效</span>
      <span v-if="sbom.build.historical" class="tag">歷史補登</span>
      <span>版本 {{ sbom.build.version }}</span><span>第 {{ sbom.number }} 次匯入</span><span>CycloneDX {{ sbom.specVersion }}</span>
      <span>{{ time(sbom.createdAt) }}</span><span>摘要值 <code>{{ sbom.digest.slice(0, 12) }}</code></span>
      <RouterLink :to="'/services/' + sbom.service.id + '/sboms'">歷次清冊</RouterLink>
      <RouterLink v-if="sbom.effective" :to="{ path: '/assessments', query: { sbom: sbom.id } }">風險判定</RouterLink>
      <RouterLink v-if="sbom.state === 'ready'" :to="{ path: '/services/' + sbom.service.id + '/comparison', query: { to: sbom.id } }">與其他清冊比較</RouterLink>
    </div>
    <p v-if="sbom.errorCode" role="alert">匯入失敗，{{ reasonOf(sbom.errorCode) }}。</p>
    <template v-if="sbom.state === 'ready'">
      <section>
        <h2>涵蓋程度</h2>
        <div class="scroll" tabindex="0" role="region" aria-label="涵蓋程度">
          <table><thead><tr><th>類別</th><th>狀態</th><th>元件數</th><th>資料缺口</th></tr></thead>
            <tbody><tr v-for="c in sbom.coverage" :key="c.category">
              <th scope="row">{{ categories[c.category] }}</th><td>{{ coverageStates[c.state] }}</td><td>{{ c.count }}</td>
              <td>{{ c.gaps.map(gapText).join('、') || '無' }}</td></tr></tbody></table>
        </div>
        <div v-if="sbom.unlistedUnknown" class="unlisted">
          <h3>公告未涵蓋版本（{{ sbom.unlistedUnknown }} 筆）</h3>
          <p class="muted">以下元件版本不在公告列明範圍內，標註為「版本範圍不明（未知）」。不建立告警，且絕不可視為確認不受影響。</p>
          <ul v-if="unlisted?.items.length">
            <li v-for="a in unlisted.items" :key="a.id">
              <RouterLink :to="'/assessments/' + a.id">{{ a.vulnerability?.key }} · {{ a.component ? a.component.name + ' ' + (a.component.version || '缺少版本') : categories[a.category] }}</RouterLink>
              <span class="tag gap">版本範圍不明（未知）</span>
            </li>
          </ul>
          <p v-if="unlisted && unlisted.total > unlisted.items.length" class="muted">只列出前 {{ unlisted.items.length }} 筆，共 {{ unlisted.total }} 筆。</p>
          <p><RouterLink :to="{ path: '/assessments', query: { sbom: sbom.id, verdict: 'undetermined' } }">查看全部未知判定</RouterLink></p>
        </div>
      </section>
      <DependencyTree :key="sbom.id" :sbom-id="sbom.id" :coverage="sbom.coverage" />
      <ComponentList :key="sbom.id" :sbom-id="sbom.id" />
    </template>
    <BuildRetirement :key="sbom.build.rowVersion" :build="sbom.build" :allowed="!!service?.canDeploy" @saved="load" />
  </template>
</template>

<style scoped>
.unlisted { margin-top: 1rem; padding-top: .8rem; border-top: 1px solid var(--rule); }
.unlisted h3 { font-size: 1rem; margin: 0 0 .35rem; }
.unlisted ul { margin: .4rem 0; padding-left: 1.2rem; }
.unlisted li { margin: .3rem 0; }
.gap { margin-left: .5rem; }
</style>
