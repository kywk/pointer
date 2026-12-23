<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { usePaged } from './usePaged'
import type { Software } from './exposure'

const route = useRoute()
const router = useRouter()
const { page, items, busy, error, load, more } = usePaged<Software>('components')
const query = shallowRef(String(route.query.q ?? ''))
const risk = shallowRef(route.query.risk === '1')
function search() {
  router.replace({ query: { q: query.value || undefined, risk: risk.value ? '1' : undefined } })
  load({ q: query.value, risk: risk.value ? '1' : undefined })
}
onMounted(() => load({ q: query.value, risk: risk.value ? '1' : undefined }))
</script>

<template>
  <h1>元件</h1>
  <p v-if="error" role="alert">{{ error }}</p>
  <section>
    <p class="muted">彙整你可查看的服務在各建置有效清冊中的元件，包含已不再部署的建置。</p>
    <search><form class="row filters" @submit.prevent="search">
      <label>元件名稱或套件座標<input v-model.trim="query" type="search" autocorrect="off" spellcheck="false" /></label>
      <label class="check"><input v-model="risk" type="checkbox" /> 只看有漏洞的元件</label>
      <button :disabled="busy">篩選</button>
    </form></search>
    <p v-if="page" class="muted" role="status">共 {{ page.total }} 個元件</p>
    <p v-if="page && !page.total">沒有符合的元件。尚未匯入清冊的服務不在此列。</p>
    <article v-for="c in items" :key="c.id" class="record">
      <RouterLink :to="'/components/' + c.id"><strong>{{ c.name }}</strong></RouterLink>
      <div class="row tags"><span v-if="c.kev" class="tag alarm">已遭利用</span><span v-if="c.confirmed" class="tag" :class="{ alarm: (c.score ?? 0) >= 9 }">{{ c.confirmed }} 個漏洞{{ c.score === null ? '' : '，最高 CVSS ' + c.score.toFixed(1) }}</span>
        <span v-if="c.suspected" class="tag">{{ c.suspected }} 個疑似</span><span>{{ c.services }} 個服務</span>
        <span>版本 {{ c.sample.map(v => v || '未註明').join('、') }}{{ c.versions > c.sample.length ? ' 等 ' + c.versions + ' 種' : '' }}</span><span>{{ c.package ?? '缺少套件座標' }}</span></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>
