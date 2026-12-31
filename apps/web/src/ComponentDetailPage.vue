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

const id = Number(useRoute().params.id)
const session = useSession()
const { run, error } = useTask()
const item = shallowRef<SoftwareDetail>()
onMounted(() => run(async () => { item.value = await session.api('components/' + id) }))
const version = (v: string) => v || '缺少版本'
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!item" class="ds-panel"><SkeletonBlock :rows="8" /></section>
  <template v-if="item">
    <header class="ds-head"><h1 class="ds-title">{{ item.name }}</h1>
      <div class="row tags"><span>{{ item.package ?? '缺少套件座標，無法與公告自動比對' }}</span><span>{{ item.services }} 個服務</span><span>{{ item.versions }} 種版本</span></div>
    </header>
    <section class="ds-panel">
      <h2>版本</h2>
      <div class="scroll" tabindex="0" role="region" aria-label="版本">
        <table><thead><tr><th>版本</th><th>正式環境</th><th>服務</th><th>建置</th><th>漏洞</th></tr></thead>
          <tbody><tr v-for="r in item.releases" :key="r.version"><th scope="row">{{ version(r.version) }}</th><td>{{ r.production ? r.production + ' 個服務運行中' : '沒有運行紀錄' }}</td><td>{{ r.services }}</td><td>{{ r.builds }}</td>
            <td>{{ r.confirmed }} 個確認{{ r.suspected ? '、' + r.suspected + ' 個疑似' : '' }}</td></tr></tbody></table>
      </div>
      <p v-if="item.versions > item.releases.length" class="muted">只列出 {{ item.releases.length }} 種版本，共 {{ item.versions }} 種。</p>
    </section>
    <section class="ds-panel">
      <h2>漏洞</h2>
      <p v-if="!item.vulnerabilities.length">現有情資沒有命中這些版本。{{ item.package ? '' : '元件缺少套件座標，不能據此認定安全。' }}</p>
      <article v-for="v in item.vulnerabilities" :key="v.key" class="record">
        <RouterLink :to="vulnerabilityPath(v.key)"><strong>{{ v.key }}</strong></RouterLink><span v-if="v.title && !v.title.startsWith(v.key)" class="title">{{ v.title }}</span>
        <div class="row tags"><SeverityBadge :score="v.score" :kev="v.kev" /><span class="ds-status" :data-tone="v.verdict === 'confirmed' ? 'danger' : undefined">{{ verdicts[v.verdict] }}</span>
          <span>受影響版本 {{ v.versions.map(version).join('、') }}</span><span>{{ v.services }} 個服務</span></div>
      </article>
    </section>
    <ComponentOccurrences :id="id" :name="item.name" :versions="item.releases.map(r => r.version)" />
  </template>
</template>

<style scoped>
.title { margin-left: .5rem; }
</style>
