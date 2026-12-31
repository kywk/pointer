<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { reasonOf, time } from './labels'
import type { Assessment } from './assessment'
import { categories, coverageStates, gapText, ingestSources, sbomStates, sourceProviders, type Sbom } from './inventory'
import type { Service } from './exposure'
import BuildRetirement from './BuildRetirement.vue'
import ComponentList from './ComponentList.vue'
import DependencyTree from './DependencyTree.vue'
import ServiceTrail from './ServiceTrail.vue'
import SkeletonBlock from './SkeletonBlock.vue'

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
    <ServiceTrail :project="service?.project" :service="sbom.service" :page="{ to: '/sboms/' + sbom.id, name: '建置 ' + sbom.build.name }" />
    <header class="ds-head"><h1 class="ds-title">{{ sbom.service.name }} · 建置 {{ sbom.build.name }}</h1>
      <div class="row tags">
        <span class="ds-status">{{ sbomStates[sbom.state] }}</span><span v-if="sbom.effective" class="ds-status">目前有效</span>
        <span v-if="sbom.build.historical" class="ds-status">歷史補登</span>
        <span class="ds-status">{{ ingestSources[sbom.build.ingestSource] ?? sbom.build.ingestSource }}</span>
        <span v-if="sbom.build.branch">分支 {{ sbom.build.branch }}</span>
        <span v-if="sbom.build.commitSha">Commit <code class="mono" :title="sbom.build.commitSha">{{ sbom.build.commitSha.slice(0, 12) }}</code></span>
        <span>版本 {{ sbom.build.version }}</span><span>第 {{ sbom.number }} 次匯入</span><span>CycloneDX {{ sbom.specVersion }}</span>
        <span>{{ time(sbom.createdAt) }}</span><span>摘要值 <code class="mono">{{ sbom.digest.slice(0, 12) }}</code></span>
        <RouterLink :to="'/services/' + sbom.service.id + '/sboms'">歷次清冊</RouterLink>
        <RouterLink v-if="sbom.effective" :to="{ path: '/assessments', query: { sbom: sbom.id } }">風險判定</RouterLink>
        <RouterLink v-if="sbom.state === 'ready'" :to="{ path: '/services/' + sbom.service.id + '/comparison', query: { to: sbom.id } }">與其他清冊比較</RouterLink>
      </div>
    </header>
    <p v-if="sbom.errorCode" role="alert">匯入失敗，{{ reasonOf(sbom.errorCode) }}。</p>
    <section class="ds-panel">
      <h2>原始碼座標</h2>
      <dl v-if="hasSourceCoordinates" class="coords">
        <dt>匯入方式</dt><dd>{{ ingestSources[sbom.build.ingestSource] ?? sbom.build.ingestSource }}</dd>
        <template v-if="sbom.build.sourceProvider"><dt>來源平台</dt><dd>{{ sourceProviders[sbom.build.sourceProvider] ?? sbom.build.sourceProvider }}</dd></template>
        <template v-if="sbom.build.repoUrl"><dt>儲存庫網址</dt><dd><code class="mono">{{ sbom.build.repoUrl }}</code></dd></template>
        <template v-if="sbom.build.branch"><dt>分支</dt><dd><code class="mono">{{ sbom.build.branch }}</code></dd></template>
        <template v-if="sbom.build.commitSha"><dt>Commit SHA</dt><dd><code class="mono">{{ sbom.build.commitSha }}</code></dd></template>
      </dl>
      <p v-else class="muted">未綁定原始碼座標（受控程式碼分析將無法檢出對應提交）。</p>
    </section>
    <template v-if="sbom.state === 'ready'">
      <section class="ds-panel">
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
              <span class="ds-status gap">版本範圍不明（未知）</span>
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
.coords { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .35rem 1rem; margin: .6rem 0 0; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.unlisted { margin-top: 1rem; padding-top: .8rem; border-top: 1px solid var(--rule); }
.unlisted h3 { font-size: 15px; margin: 0 0 .35rem; }
.unlisted ul { margin: .4rem 0; padding-left: 1.2rem; }
.unlisted li { margin: .3rem 0; }
.gap { margin-left: .5rem; }
</style>
