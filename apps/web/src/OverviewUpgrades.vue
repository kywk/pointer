<script setup lang="ts">
import type { Overview } from './reading'

const { upgrades } = defineProps<{ upgrades: NonNullable<Overview['upgrades']> }>()
type Item = NonNullable<Overview['upgrades']>['items'][number]
const target = (u: Item) => !u.target ? '修補版本未知' : '建議升級至 ' + u.target + (u.unfixed ? '，另有 ' + u.unfixed + ' 個漏洞尚無已知修補版本' : ' 或更新版本')
</script>

<template>
  <section>
    <h2>待升級元件</h2>
    <p v-if="!upgrades.total">未結案告警中沒有需要升級的元件。</p>
    <article v-for="u in upgrades.items" :key="u.package + u.name + u.version" class="record">
      <strong>{{ u.name }} {{ u.version || '缺少版本' }}</strong>
      <div>{{ target(u) }}</div>
      <div class="row tags"><span v-if="u.kev" class="tag alarm">已遭利用</span><span v-if="u.score !== null" class="tag" :class="{ alarm: u.score >= 9 }">CVSS {{ u.score.toFixed(1) }}</span>
        <span>{{ u.vulnerabilities }} 個漏洞</span><span>{{ u.services.slice(0, 5).map(s => s.name).join('、') }}{{ u.services.length > 5 ? ' 等 ' + u.services.length + ' 個服務' : '' }}</span></div>
    </article>
    <p v-if="upgrades.total > upgrades.items.length" class="muted">只列出最嚴重的 {{ upgrades.items.length }} 項，共 {{ upgrades.total }} 項。</p>
  </section>
</template>
