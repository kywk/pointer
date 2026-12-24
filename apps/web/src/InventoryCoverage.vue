<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useSession, type Page } from './session'
import { messageOf } from './useTask'
import { time } from './labels'
import { categories, coverageStates, gapText, type Sbom } from './inventory'
import { buildText } from './exposure'

const { sboms } = defineProps<{ sboms: Page<Sbom> }>()
const session = useSession()
const id = Number(useRoute().params.id)
const found = shallowRef<Page<Sbom>>()
const error = shallowRef('')
watch(() => sboms, async () => {
  error.value = ''
  try {
    found.value = await session.api('services/' + id + '/sboms?current=true&limit=1')
  } catch (e) {
    error.value = messageOf(e)
  }
}, { immediate: true })
const latest = computed(() => found.value?.items[0])
const gaps = computed(() => latest.value?.coverage.filter(c => c.gaps.length) ?? [])
</script>

<template>
  <section>
    <h2>清冊完整度</h2>
    <p v-if="error" role="alert">{{ error }}</p>
    <p v-else-if="!sboms.total">尚未匯入清冊，風險尚未評估，不能視為安全。</p>
    <p v-else-if="found && !latest">已有 {{ sboms.total }} 份清冊，但沒有目前有效的清冊（匯入尚未完成，或建置為歷史補登、已停用）。現行版本的風險尚未評估，不能視為安全。</p>
    <template v-else-if="latest">
      <p>最新清冊 <RouterLink :to="'/sboms/' + latest.id">{{ buildText(latest.build) }}</RouterLink>，{{ latest.components }} 個元件，{{ time(latest.createdAt) }} 匯入。共 {{ sboms.total }} 份清冊。</p>
      <p v-if="!gaps.length">各類元件都已列出。</p>
      <ul v-else><li v-for="c in gaps" :key="c.category"><strong>{{ categories[c.category] }}</strong> {{ coverageStates[c.state] }}：{{ c.gaps.map(gapText).join('、') }}</li></ul>
    </template>
  </section>
</template>

<style scoped>
ul { margin: 0; padding-left: 1.2rem; }
li { margin: .3rem 0; }
</style>
