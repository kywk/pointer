<script setup lang="ts">
import { watch } from 'vue'
import { useRoute } from 'vue-router'
import ListStatus from './ListStatus.vue'
import { useFilters } from './useFilters'
import { usePaged } from './usePaged'
import type { Article } from './reading'
import ArticleLines from './ArticleLines.vue'

const route = useRoute()
const { page, items, busy, load, more, status } = usePaged<Article>('articles')
const { form, apply: search, filtered } = useFilters(['q', 'unconfirmed'])
watch(() => route.query, () => load({ ...form }), { immediate: true })
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">資安新聞</h1></header>
  <search>
    <form class="ds-toolbar filters" @submit.prevent="search">
      <label>關鍵字<input v-model.trim="form.q" type="search" name="q" maxlength="200" autocorrect="off" spellcheck="false" /></label>
      <label class="check ds-check"><input v-model="form.unconfirmed" type="checkbox" true-value="1" false-value="" /> 只看待確認情資</label>
      <button :disabled="busy">搜尋</button>
    </form>
  </search>
  <section class="ds-panel">
    <p class="muted">「待確認」表示目前只有媒體報導，還沒有審核過的來源佐證，不會據此判定公司服務受影響。</p>
    <ListStatus v-bind="status" unit="篇" />
    <p v-if="page && !page.total" class="ds-empty">{{ filtered ? '找不到符合的報導。' : '尚未取得新聞，請系統管理者啟用新聞來源。' }}</p>
    <ArticleLines :items="items" />
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="busy" @click="more">載入更多</button>
  </section>
</template>
