import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createPinia, setActivePinia } from 'pinia'
import { createServer } from 'vite'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'

const vite = await createServer({ optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, watch: null, hmr: false } })
after(() => vite.close())

const { ingestSources, sourceProviders } = await vite.ssrLoadModule('/src/inventory.ts')
const SbomUpload = (await vite.ssrLoadModule('/src/SbomUpload.vue')).default
const ServiceIngestTokens = (await vite.ssrLoadModule('/src/ServiceIngestTokens.vue')).default

test('inventory.ts exports ingestSources and sourceProviders in zh-TW', () => {
  assert.deepEqual(ingestSources, {
    manual: '手動匯入',
    husky: 'Husky CI/CD',
    ci: 'CI/CD 推送',
  })
  assert.deepEqual(sourceProviders, {
    github: 'GitHub',
    gitlab: 'GitLab',
    gitea: 'Gitea',
    bitbucket: 'Bitbucket',
    azure_devops: 'Azure DevOps',
    other: '其他',
  })
})

test('SbomUpload renders collapsed source coordinate fields without label collision', async () => {
  const pinia = createPinia()
  setActivePinia(pinia)
  const app = createSSRApp(SbomUpload, { serviceId: 7 })
  app.use(pinia)
  const html = await renderToString(app)

  assert.match(html, /<details class="coords"[^>]*>/)
  assert.doesNotMatch(html, /<details[^>]*\bopen\b/)
  assert.match(html, /<summary[^>]*>原始碼座標（選填）<\/summary>/)
  assert.match(html, /儲存庫網址/)
  assert.match(html, /name="repoUrl"[^>]*maxlength="500"/)
  assert.match(html, /Commit SHA/)
  assert.match(html, /name="commitSha"[^>]*pattern="\[0-9a-fA-F\]\{40\}\(\[0-9a-fA-F\]\{24\}\)\?"/)
  assert.match(html, /分支/)
  assert.match(html, /name="branch"[^>]*maxlength="255"/)
  assert.match(html, /來源平台/)
  assert.match(html, /name="sourceProvider"/)
  for (const label of Object.values(sourceProviders)) {
    assert.match(html, new RegExp(`>${label}<`))
  }
  // Existing required label remains exact.
  assert.equal((html.match(/<label[^>]*>版本<input/g) ?? []).length, 1)
})

test('ServiceIngestTokens renders create form cleanly', async () => {
  const pinia = createPinia()
  setActivePinia(pinia)
  const app = createSSRApp(ServiceIngestTokens, { serviceId: 7 })
  app.use(pinia)
  const html = await renderToString(app)

  assert.match(html, /CI\/CD 推送權杖/)
  assert.match(html, /僅限此服務使用/)
  assert.match(html, /權杖名稱/)
  assert.match(html, /maxlength="160"[^>]*required/)
  assert.match(html, /有效天數（選填）/)
  assert.match(html, /type="number"[^>]*min="1"[^>]*max="3650"/)
  assert.match(html, /建立推送權杖/)
})
