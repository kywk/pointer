<script setup lang="ts">
import { computed, shallowRef, watch } from 'vue'
import { useSession } from './session'
import type { DigestStatus } from './digest'
import DigestText from './DigestText.vue'
import { t } from './i18n'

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
    <div class="row"><h2 id="ai-digest">{{ status.digest?.title ?? t('intelligence.keyPointsInTraditionalChinese') }}</h2><span class="ds-status">{{ t('intelligence.aiGenerated') }}</span></div>
    <p v-if="!status.digest">{{ status.state === 'waiting' ? t('intelligence.aiIsPreparingThisSummary') : t('intelligence.aiCannotSummarizeThisContent') }}</p>
    <template v-else>
      <p v-if="status.outdated" role="status" class="warning">{{ t('intelligence.theSourceHasChangedSince') }}</p>
      <DigestText :digest="status.digest" :list="t('intelligence.publicRemediationAdvice')" />
    </template>
    <p>{{ t('intelligence.knownFixedVersionsFromReviewed') }}<template v-if="!status.fixes.length">{{ t('intelligence.unknown') }}</template></p>
    <ul v-if="status.fixes.length" class="fixes"><li v-for="f in status.fixes" :key="f.key + f.package + f.release">{{ f.package }}<template v-if="f.release">{{ t('intelligence.release', { release: f.release }) }}</template> <strong>{{ f.versions.join(t('common.separator')) }}</strong> <small>{{ f.key }}</small></li></ul>
  </section>
</template>

<style scoped>
.fixes { margin: .4rem 0; padding-left: 1.3rem; overflow-wrap: anywhere; }
.row { gap: .7rem; }
</style>
