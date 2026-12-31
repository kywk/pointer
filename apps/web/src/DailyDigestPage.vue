<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession } from './session'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { dayName, type DailyDigest, type PublicDigest } from './digest'
import DigestText from './DigestText.vue'

const route = useRoute()
const session = useSession()
const { run, error } = useTask()
const { page, items, busy, error: listError, load, more } = usePaged<DailyDigest>('digests')
const item = shallowRef<PublicDigest>()
const earlier = computed(() => items.value.filter(d => d.id !== item.value?.id))
load({})
// Without a number in the address, the page opens the latest day.
const wanted = computed(() => Number(route.params.id) || page.value?.items[0]?.id)
watch(wanted, id => {
  item.value = undefined
  if (id) run(async () => { item.value = await session.api('digests/' + id) })
}, { immediate: true })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">每日公開情資{{ route.params.id && item ? ' · ' + dayName(item.day!) : '' }}</h1></header>
  <p v-if="error || listError" role="alert">{{ error || listError }}</p>
  <p class="muted">AI 只依公開文件彙整，不含公司的服務、清冊或告警。公司受影響的情況請看<RouterLink to="/alerts">告警</RouterLink>。</p>
  <section v-if="page && !page.total && !item" class="ds-panel"><p>尚無每日彙整。啟用 AI 後，系統會在每日摘要時間整理前一天的公開情資。仍可直接閱讀<RouterLink to="/news">資安新聞</RouterLink>。</p></section>
  <section v-if="item" class="ds-panel">
    <p class="muted day">{{ dayName(item.day!) }}</p>
    <div class="row"><h2>{{ item.title }}</h2><span class="ds-status">AI 產出</span></div>
    <DigestText :digest="item" list="主題" />
  </section>
  <section v-if="earlier.length" class="ds-panel">
    <h2>其他日期</h2>
    <article v-for="d in earlier" :key="d.id" class="record"><RouterLink :to="'/daily/' + d.id"><strong>{{ dayName(d.day) }}</strong></RouterLink><div>{{ d.title }}</div></article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>

<style scoped>
.day { margin: 0 0 .3rem; }
.row { gap: .7rem; }
</style>
