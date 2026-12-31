<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { severities, termText, type Article, type Vulnerability, type Watchlist } from './reading'
import ArticleLines from './ArticleLines.vue'
import VulnerabilityLines from './VulnerabilityLines.vue'
import WatchlistEditor from './WatchlistEditor.vue'
import SkeletonBlock from './SkeletonBlock.vue'

const route = useRoute()
const router = useRouter()
const session = useSession()
const { run, busy, error } = useTask()
const list = shallowRef<Watchlist>()
const editing = shallowRef(false)
const removing = shallowRef(false)
const vulnerabilities = usePaged<Vulnerability>('vulnerabilities', 10)
const articles = usePaged<Article>('articles', 10)
function show() {
  editing.value = removing.value = false
  run(async () => {
    const id = String(route.params.id)
    list.value = await session.api('watchlists/' + id)
    await Promise.all([vulnerabilities.load({ watchlist: id }), articles.load({ watchlist: id })])
  })
}
watch(() => route.params.id, show, { immediate: true })
function remove() {
  run(async () => {
    await session.api('watchlists/' + list.value!.id, 'DELETE')
    await router.replace('/watchlists')
  })
}
</script>

<template>
  <p v-if="error" role="alert">{{ error }}</p>
  <section v-else-if="!list" class="ds-panel"><SkeletonBlock :rows="6" /></section>
  <template v-if="list">
    <header class="ds-head"><h1 class="ds-title">{{ list.name }}</h1>
      <div v-if="list.canManage && !editing" class="ds-actions"><button type="button" class="quiet" @click="editing = true">修改</button>
        <button v-if="!removing" type="button" class="quiet" @click="removing = true">刪除</button>
        <template v-else><button type="button" class="primary" :disabled="busy" @click="remove">確定刪除</button><button type="button" class="quiet" @click="removing = false">保留</button></template></div>
      <div class="row tags"><span class="ds-status">{{ list.team ? list.team.name + '全體成員' : '個人' }}</span>
      <span v-for="t in list.terms" :key="t.kind + t.value">{{ termText(t) }}</span><span v-if="list.severity">嚴重度 {{ severities[list.severity] }}</span>
      <span>{{ list.notify ? '有新情資時通知' : '不通知' }}</span><span v-if="list.team">由 {{ list.createdBy.name }} 建立</span></div></header>
    <WatchlistEditor v-if="editing" :key="list.version" :list="list" @saved="show" @close="editing = false" />
    <p v-if="vulnerabilities.error.value || articles.error.value" role="alert">{{ vulnerabilities.error.value || articles.error.value }}</p>
    <section class="ds-panel">
      <h2>符合的漏洞 <small v-if="vulnerabilities.page.value">{{ vulnerabilities.page.value.total }} 個</small></h2>
      <p v-if="vulnerabilities.page.value?.total === 0">目前沒有符合的漏洞。之後收到時會列在這裡。</p>
      <VulnerabilityLines :items="vulnerabilities.items.value" />
      <button v-if="vulnerabilities.page.value?.nextCursor" type="button" class="quiet" :disabled="vulnerabilities.busy.value" @click="vulnerabilities.more">載入更多漏洞</button>
    </section>
    <section class="ds-panel">
      <h2>相關報導 <small v-if="articles.page.value">{{ articles.page.value.total }} 篇</small></h2>
      <p v-if="articles.page.value?.total === 0">目前沒有相關報導。</p>
      <ArticleLines :items="articles.items.value" />
      <button v-if="articles.page.value?.nextCursor" type="button" class="quiet" :disabled="articles.busy.value" @click="articles.more">載入更多報導</button>
    </section>
  </template>
</template>
