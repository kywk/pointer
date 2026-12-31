<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useSession } from './session'
import type { DigestStatus } from './digest'
import DigestText from './DigestText.vue'

// The path of a report or of a vulnerability. Its page works without this part.
const { subject } = defineProps<{ subject: string }>()
const session = useSession()
const status = shallowRef<DigestStatus>()
const shown = computed(() => status.value && (status.value.digest || status.value.state === 'waiting' || status.value.state === 'failed'))
watch(() => subject, async path => {
  status.value = undefined
  try {
    const answer = await session.api<DigestStatus>(path + '/digest')
    if (path === subject) status.value = answer
  } catch { /* The original text below stays readable. */ }
}, { immediate: true })
</script>

<template>
  <section v-if="shown && status" class="ds-panel" aria-labelledby="ai-digest">
    <div class="row"><h2 id="ai-digest">{{ status.digest?.title ?? '繁體中文重點' }}</h2><span class="ds-status">AI 產出</span></div>
    <p v-if="!status.digest">{{ status.state === 'waiting' ? 'AI 整理中，完成後重新開啟本頁即可查看。' : 'AI 目前無法整理這份內容，請閱讀下方原文。' }}</p>
    <template v-else>
      <p v-if="status.outdated" role="status" class="warning">整理之後來源已有更新，請以下方最新原文為準。</p>
      <DigestText :digest="status.digest" list="公開修補建議" />
    </template>
    <p>已知修補版本（依審核過的公告整理，非 AI 產出）：<template v-if="!status.fixes.length">未知</template></p>
    <ul v-if="status.fixes.length" class="fixes"><li v-for="f in status.fixes" :key="f.key + f.package + f.release">{{ f.package }}<template v-if="f.release">（{{ f.release }}）</template> <strong>{{ f.versions.join('、') }}</strong> <small>{{ f.key }}</small></li></ul>
  </section>
</template>

<style scoped>
.fixes { margin: .4rem 0; padding-left: 1.3rem; overflow-wrap: anywhere; }
.row { gap: .7rem; }
</style>
