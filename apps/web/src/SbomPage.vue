<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { reasonOf, time } from './labels'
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
function load() {
  return run(async () => {
    sbom.value = await session.api('sboms/' + route.params.id)
    service.value = await session.api('services/' + sbom.value!.service.id)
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
      </section>
      <DependencyTree :key="sbom.id" :sbom-id="sbom.id" :coverage="sbom.coverage" />
      <ComponentList :key="sbom.id" :sbom-id="sbom.id" />
    </template>
    <BuildRetirement :key="sbom.build.rowVersion" :build="sbom.build" :allowed="!!service?.canDeploy" @saved="load" />
  </template>
</template>
