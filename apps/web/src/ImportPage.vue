<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef, useTemplateRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { runStates, time } from './labels'
import { refusalOf, type BundleImport } from './bundle'
import SignerList from './SignerList.vue'
import SkeletonBlock from './SkeletonBlock.vue'
import RichText from './RichText'
import { t } from './i18n'

const session = useSession()
const { run, busy, error } = useTask()
const { page, items, busy: loading, error: failure, load, more } = usePaged<BundleImport>('intelligence/imports', 10)
const current = shallowRef<BundleImport>()
const file = useTemplateRef('file')
const notice = shallowRef('')
const opened = shallowRef<number>()
// The same key is reused until an answer arrives, so a retry cannot upload twice.
let key = crypto.randomUUID()

async function refresh() {
  current.value = (await session.api<Page<BundleImport>>('intelligence/imports?applied=true&limit=1')).items[0]
  await load()
  const unfinished = items.value.find(running)
  if (unfinished && !following.value) follow(unfinished.id)
}
onMounted(() => run(refresh))
function changed() {
  key = crypto.randomUUID()
  if (!following.value) notice.value = ''
}

// The job goes on without this page and may take longer than any one wait, so
// the import is asked about until it ends.
const following = shallowRef<number>()
let timer: number | undefined
let left = false
onUnmounted(() => {
  left = true
  clearTimeout(timer)
})
const running = (i: BundleImport) => i.state === 'queued' || i.state === 'running'
function follow(id: number) {
  if (left) return
  following.value = id
  notice.value = t('intelligence.verifyingAndImportingTheFirst')
  timer = window.setTimeout(check, 1000, id)
}
async function check(id: number) {
  let done: BundleImport | undefined
  try {
    done = await session.api('intelligence/imports/' + id)
  } catch { /* A lost answer says nothing about the job. */ }
  if (left) return
  if (!done || running(done)) {
    timer = window.setTimeout(check, 5000, id)
    return
  }
  following.value = undefined
  const succeeded = done.state === 'succeeded'
  notice.value = !succeeded ? '' : done.result?.repeated ? t('intelligence.thisBundleWasAlreadyImported') : t('intelligence.importCompleteAffectedServicesAre')
  if (succeeded && file.value) file.value.value = ''
  await run(refresh)
  if (!succeeded) error.value = t('intelligence.notImportedAndTheExisting', { refusalOf: refusalOf(done) })
}
function send() {
  const chosen = file.value?.files?.[0]
  if (!chosen) return
  run(async () => {
    notice.value = t('intelligence.uploadingKeepThisPageOpen')
    try {
      const { importId } = await session.start<{ importId: number }>('intelligence/imports?name=' + encodeURIComponent(chosen.name.slice(0, 160)), key, chosen)
      changed()
      follow(importId)
    } catch (e) {
      notice.value = ''
      throw e
    } finally {
      await refresh()
    }
  })
}
</script>

<template>
  <header class="ds-head"><h1 class="ds-title">{{ t('intelligence.offlineImports') }}</h1></header>
  <p v-if="error || failure" role="alert">{{ error || failure }}</p>
  <p v-if="notice" role="status">{{ notice }}</p>
  <section class="ds-panel" aria-labelledby="current">
    <h2 id="current">{{ t('intelligence.currentData') }}</h2>
    <SkeletonBlock v-if="!page && !error && !failure" :rows="2" />
    <p v-else-if="page && !current"><RichText :text="t('intelligence.noOfflineBundleImportedYet')"><template #command><code>pointer-cli</code></template></RichText></p>
    <dl v-if="current?.bundle" class="grid">
      <div><dt>{{ t('intelligence.dataVersion') }}</dt><dd>{{ current.bundle.version }}</dd></div>
      <div><dt>{{ t('intelligence.importedAt') }}</dt><dd>{{ time(current.appliedAt) }}</dd></div>
      <div><dt>{{ t('intelligence.dataCoversUntil') }}</dt><dd>{{ time(current.bundle.coveredTo) }}</dd></div>
      <div><dt>{{ t('intelligence.signer') }}</dt><dd>{{ current.signer }}</dd></div>
    </dl>
    <small v-if="current"><RichText :text="t('intelligence.theCoverageDateIsThe')"><template #link><RouterLink to="/sources">{{ t('intelligence.intelSources') }}</RouterLink></template></RichText></small>
  </section>
  <section v-if="session.admin" class="ds-panel">
    <form aria-labelledby="upload" @submit.prevent="send">
      <h2 id="upload">{{ t('intelligence.importBundle') }}</h2>
      <label>{{ t('intelligence.offlineBundle') }}<input ref="file" type="file" accept=".zip,application/zip" required aria-describedby="upload-help" @change="changed" /></label>
      <small id="upload-help">{{ t('intelligence.pointerChecksTheSignerContent') }}</small>
      <div><button class="primary" :disabled="busy || following !== undefined">{{ t('intelligence.verifyAndImport') }}</button></div>
    </form>
  </section>
  <section class="ds-panel" aria-labelledby="history">
    <h2 id="history">{{ t('intelligence.importHistory') }}</h2>
    <SkeletonBlock v-if="!page && !error && !failure" :rows="2" />
    <p v-if="page && !items.length">{{ t('intelligence.noImportsYet') }}</p>
    <article v-for="i in items" :key="i.id" class="record">
      <div class="row spread">
        <div><strong>{{ i.name }}</strong>
          <div class="row tags">
            <span class="ds-status" :data-tone="i.state === 'failed' ? 'danger' : undefined">{{ i.state === 'failed' ? t('intelligence.notImported') : i.repeats ? t('intelligence.duplicateNoChanges') : runStates[i.state] }}</span>
            <span v-if="i.bundle">{{ t('intelligence.version', { version: i.bundle.version, base: i.bundle.base ? t('intelligence.continuesVersion', { base: i.bundle.base }) : t('intelligence.fullBundle') }) }}</span>
            <span>{{ t('intelligence.uploadedBy', { createdAt: time(i.createdAt), createdBy: i.createdBy }) }}</span>
            <span v-if="i.result && !i.repeats">{{ t('intelligence.addedRevisedUnchanged', { added: i.result.added, revised: i.result.revised, unchanged: i.result.unchanged }) }}</span>
          </div></div>
        <button v-if="i.bundle" type="button" class="quiet" :aria-expanded="opened === i.id" @click="opened = opened === i.id ? undefined : i.id">{{ t('intelligence.sourcesInDetail') }}</button>
      </div>
      <p v-if="i.state === 'failed'">{{ refusalOf(i) }}</p>
      <div v-if="opened === i.id && i.bundle" class="scroll" tabindex="0" role="region" :aria-label="t('intelligence.bundleSources')"><table>
        <thead><tr><th scope="col">{{ t('intelligence.source2') }}</th><th scope="col">{{ t('intelligence.documents') }}</th><th scope="col">{{ t('intelligence.coversUntil') }}</th><th scope="col">{{ t('intelligence.readByConnectedHostAt') }}</th></tr></thead>
        <tbody><tr v-for="s in i.bundle.sources" :key="s.url"><td>{{ s.name }}</td><td>{{ s.documents }}</td><td>{{ time(s.coveredTo) }}</td><td>{{ time(s.collectedAt) }}</td></tr></tbody>
      </table></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="loading" @click="more">{{ t('common.loadMore') }}</button>
  </section>
  <SignerList v-if="session.admin || session.security" />
</template>
