<script setup lang="ts">
import { shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { usePaged } from './usePaged'
import type { Article } from './reading'
import ArticleLines from './ArticleLines.vue'

const route = useRoute()
const router = useRouter()
const { page, items, busy, error, load, more } = usePaged<Article>('articles')
const query = shallowRef('')
const unconfirmed = shallowRef(false)
// The address holds the filters, so results can be shared and revisited.
watch(() => route.query, q => {
  query.value = String(q.q ?? '')
  unconfirmed.value = !!q.unconfirmed
  load({ q: query.value, unconfirmed: unconfirmed.value ? '1' : '' })
}, { immediate: true })
function search() {
  router.push({ query: { q: query.value || undefined, unconfirmed: unconfirmed.value ? '1' : undefined } })
}
</script>

<template>
  <h1>資安新聞</h1>
  <p v-if="error" role="alert">{{ error }}</p>
  <section>
    <search>
      <form class="row filters" @submit.prevent="search">
        <label>關鍵字<input v-model.trim="query" type="search" name="q" maxlength="200" autocorrect="off" spellcheck="false" /></label>
        <label class="check"><input v-model="unconfirmed" type="checkbox" /> 只看待確認情資</label>
        <button :disabled="busy">搜尋</button>
      </form>
    </search>
    <p class="muted">「待確認」表示目前只有媒體報導，還沒有審核過的來源佐證，不會據此判定公司服務受影響。</p>
    <p v-if="page" class="muted" role="status">共 {{ page.total }} 篇</p>
    <p v-if="page && !page.total">{{ route.query.q || route.query.unconfirmed ? '找不到符合的報導。' : '尚未取得新聞，請系統管理者啟用新聞來源。' }}</p>
    <ArticleLines :items="items" />
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>
