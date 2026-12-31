<script setup lang="ts">
import { watch } from 'vue'
import { useRoute } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import type { Software } from './exposure'
import SeverityBadge from './SeverityBadge.vue'

const route = useRoute()
const { page, items, busy, load, more, status } = usePaged<Software>('components')
const { form, apply: search } = useFilters(['q', 'risk'])
watch(() => route.query, () => load({ ...form }), { immediate: true })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">元件</h1></header>
  <search><form class="ds-toolbar filters" @submit.prevent="search">
    <label>元件名稱或套件座標<input v-model.trim="form.q" type="search" autocorrect="off" spellcheck="false" /></label>
    <label class="check ds-check"><input v-model="form.risk" type="checkbox" true-value="1" false-value="" /> 只看有漏洞的元件</label>
    <button :disabled="busy">篩選</button>
  </form></search>
  <section class="ds-panel">
    <p class="muted">彙整你可查看的服務在各建置有效清冊中的元件，包含已不再部署的建置。</p>
    <ListStatus v-bind="status" unit="個元件" />
    <p v-if="page && !page.total" class="ds-empty">沒有符合的元件。尚未匯入清冊的服務不在此列。</p>
    <article v-for="c in items" :key="c.id" class="record">
      <RouterLink :to="'/components/' + c.id"><strong>{{ c.name }}</strong></RouterLink>
      <div class="row tags"><SeverityBadge v-if="c.confirmed" :score="c.score" :kev="c.kev" :prefix="c.confirmed + ' 個漏洞，' + (c.score === null ? '' : '最高 ')" />
        <span v-if="c.suspected" class="ds-status">{{ c.suspected }} 個疑似</span><span>{{ c.services }} 個服務</span>
        <span>版本 {{ c.sample.map(v => v || '未註明').join('、') }}{{ c.versions > c.sample.length ? ' 等 ' + c.versions + ' 種' : '' }}</span><span>{{ c.package ?? '缺少套件座標' }}</span></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>
