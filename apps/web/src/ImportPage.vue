<script setup lang="ts">
import { onMounted, onUnmounted, shallowRef, useTemplateRef } from 'vue'
import { useSession, type Page } from './session'
import { useTask } from './useTask'
import { usePaged } from './usePaged'
import { runStates, time } from './labels'
import { refusalOf, type BundleImport } from './bundle'
import SignerList from './SignerList.vue'
import SkeletonBlock from './SkeletonBlock.vue'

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
  notice.value = '驗證並匯入中。首次匯入需要較久，可以離開本頁，稍後再回來查看結果。'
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
  notice.value = !succeeded ? '' : done.result?.repeated ? '這個資料包先前已匯入，沒有新增異動。' : '匯入完成，正在重新比對受影響的服務。'
  if (succeeded && file.value) file.value.value = ''
  await run(refresh)
  if (!succeeded) error.value = '未匯入，原有資料不變。' + refusalOf(done)
}
function send() {
  const chosen = file.value?.files?.[0]
  if (!chosen) return
  run(async () => {
    notice.value = '上傳中，請保持頁面開啟…'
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
  <header class="ds-head"><h1 class="ds-title">離線匯入</h1></header>
  <p v-if="error || failure" role="alert">{{ error || failure }}</p>
  <p v-if="notice" role="status">{{ notice }}</p>
  <section class="ds-panel" aria-labelledby="current">
    <h2 id="current">目前資料</h2>
    <SkeletonBlock v-if="!page && !error && !failure" :rows="2" />
    <p v-else-if="page && !current">尚未匯入離線情資包。無法連線到公開來源時，請在連網主機以 <code>pointer-cli</code> 製作資料包，再從這裡匯入。</p>
    <dl v-if="current?.bundle" class="grid">
      <div><dt>資料版本</dt><dd>{{ current.bundle.version }}</dd></div>
      <div><dt>匯入時間</dt><dd>{{ time(current.appliedAt) }}</dd></div>
      <div><dt>資料涵蓋至</dt><dd>{{ time(current.bundle.coveredTo) }}</dd></div>
      <div><dt>簽署者</dt><dd>{{ current.signer }}</dd></div>
    </dl>
    <small v-if="current">涵蓋日期取所有來源中最早的一個。各來源的日期請見下方明細或<RouterLink to="/sources">情資來源</RouterLink>。</small>
  </section>
  <section v-if="session.admin" class="ds-panel">
    <form aria-labelledby="upload" @submit.prevent="send">
      <h2 id="upload">匯入資料包</h2>
      <label>離線情資包<input ref="file" type="file" accept=".zip,application/zip" required aria-describedby="upload-help" @change="changed" /></label>
      <small id="upload-help">系統會先驗證簽署者、內容與版本，全部通過後才更新。未通過時，原有資料與涵蓋日期不變。</small>
      <div><button class="primary" :disabled="busy || following !== undefined">驗證並匯入</button></div>
    </form>
  </section>
  <section class="ds-panel" aria-labelledby="history">
    <h2 id="history">匯入紀錄</h2>
    <SkeletonBlock v-if="!page && !error && !failure" :rows="2" />
    <p v-if="page && !items.length">尚無匯入紀錄。</p>
    <article v-for="i in items" :key="i.id" class="record">
      <div class="row spread">
        <div><strong>{{ i.name }}</strong>
          <div class="row tags">
            <span class="ds-status" :data-tone="i.state === 'failed' ? 'danger' : undefined">{{ i.state === 'failed' ? '未匯入' : i.repeats ? '重複，未變更' : runStates[i.state] }}</span>
            <span v-if="i.bundle">版本 {{ i.bundle.version }}，{{ i.bundle.base ? '接續版本 ' + i.bundle.base : '完整包' }}</span>
            <span>{{ time(i.createdAt) }} 由 {{ i.createdBy }} 上傳</span>
            <span v-if="i.result && !i.repeats">新增 {{ i.result.added }}、修訂 {{ i.result.revised }}、未變 {{ i.result.unchanged }}</span>
          </div></div>
        <button v-if="i.bundle" type="button" class="quiet" :aria-expanded="opened === i.id" @click="opened = opened === i.id ? undefined : i.id">來源明細</button>
      </div>
      <p v-if="i.state === 'failed'">{{ refusalOf(i) }}</p>
      <div v-if="opened === i.id && i.bundle" class="scroll" tabindex="0" role="region" aria-label="資料包來源"><table>
        <thead><tr><th scope="col">來源</th><th scope="col">文件</th><th scope="col">涵蓋至</th><th scope="col">連網主機讀取時間</th></tr></thead>
        <tbody><tr v-for="s in i.bundle.sources" :key="s.url"><td>{{ s.name }}</td><td>{{ s.documents }}</td><td>{{ time(s.coveredTo) }}</td><td>{{ time(s.collectedAt) }}</td></tr></tbody>
      </table></div>
    </article>
    <button v-if="page?.nextCursor" type="button" class="quiet" :disabled="loading" @click="more">載入更多</button>
  </section>
  <SignerList v-if="session.admin || session.security" />
</template>
