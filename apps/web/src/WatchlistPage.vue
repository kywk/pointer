<script setup lang="ts">
import { onMounted, shallowRef } from 'vue'
import { useRouter } from 'vue-router'
import { usePaged } from './usePaged'
import { severities, termText, type Watchlist } from './reading'
import WatchlistEditor from './WatchlistEditor.vue'
import ListStatus from './ListStatus.vue'

const router = useRouter()
const { page, items, busy, load, more, status } = usePaged<Watchlist>('watchlists')
const adding = shallowRef(false)
onMounted(() => load({}))
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">關注清單</h1><button v-if="!adding" type="button" class="primary" @click="adding = true">新增關注清單</button></header>
  <WatchlistEditor v-if="adding" @saved="id => router.push('/watchlists/' + id)" @close="adding = false" />
  <section class="ds-panel">
    <p class="muted">訂閱與你有關的公開情資。符合清單只代表主題相關，不會因此判定公司服務受影響，也不會開立告警。</p>
    <ListStatus v-bind="status" unit="份清單" />
    <p v-if="page && !page.total" class="ds-empty">還沒有關注清單。可以訂閱產品、套件、供應商、關鍵字、技術分類、特定 CVE 或最低嚴重度。</p>
    <article v-for="w in items" :key="w.id" class="record">
      <RouterLink :to="'/watchlists/' + w.id"><strong>{{ w.name }}</strong></RouterLink>
      <div class="row tags">
        <span class="ds-status">{{ w.team ? w.team.name : '個人' }}</span>
        <span v-for="t in w.terms.slice(0, 5)" :key="t.kind + t.value">{{ termText(t) }}</span><span v-if="w.terms.length > 5">另有 {{ w.terms.length - 5 }} 項</span>
        <span v-if="w.severity">嚴重度 {{ severities[w.severity] }}</span><span v-if="!w.notify">不通知</span>
      </div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>
