<script setup lang="ts">
import { computed, nextTick, onMounted, shallowRef, useTemplateRef, watch } from 'vue'
import { useSession } from './session'
import { useTask } from './useTask'
import { confirmAction } from './confirm'
import { time } from './labels'
import type { CreatedIngestToken, IngestToken } from './inventory'
import SuccessNotice from './SuccessNotice.vue'
import RichText from './RichText'
import { t } from './i18n'

const { serviceId } = defineProps<{ serviceId: number }>()
const session = useSession()
const { run, busy, error } = useTask()

const tokens = shallowRef<IngestToken[]>([])
const loaded = shallowRef(false)
const created = shallowRef<CreatedIngestToken>()
const name = shallowRef('')
const days = shallowRef<string | number>('')
const notice = shallowRef('')
const copied = shallowRef(false)
const secretPanel = useTemplateRef<HTMLElement>('secretPanel')

const origin = computed(() => (typeof window !== 'undefined' ? window.location.origin : 'https://pointer.example'))
const examples = computed(() => [
  [
    'printf "Authorization: Bearer %s\\n" "$POINTER_CI_TOKEN" | \\',
    `curl -fsS -H @- "${origin.value}/api/v1/services/${serviceId}/sboms/ingest" \\`,
    '  -H "Idempotency-Key: $INGEST_KEY" \\',
    '  -F "file=@sbom.cdx.json" -F "ingestSource=husky" \\',
    '  -F "buildId=$BUILD_ID" -F "version=$APP_VERSION" \\',
    '  -F "commitSha=$GIT_COMMIT" -F "branch=$GIT_BRANCH" \\',
    '  -F "repoUrl=$GIT_REMOTE" -F "sourceProvider=$SOURCE_PROVIDER"',
  ].join('\n'),
  [
    'printf "Authorization: Bearer %s\\n" "$POINTER_CD_CREDENTIAL" | \\',
    `curl -fsS -H @- "${origin.value}/api/v1/services/${serviceId}/deployments/snapshots" \\`,
    '  -H "Content-Type: application/json" --data-binary @snapshot.json',
  ].join('\n'),
])

async function fetchTokens() {
  tokens.value = await session.list<IngestToken>('services/' + serviceId + '/ingest-tokens')
  loaded.value = true
}

function load() {
  return run(fetchTokens)
}

onMounted(load)
watch(() => serviceId, () => {
  created.value = undefined
  copied.value = false
  loaded.value = false
  load()
})

function isExpired(item: IngestToken) {
  return Boolean(item.expiresAt && new Date(item.expiresAt).getTime() <= Date.now())
}

function tokenStatus(item: IngestToken) {
  if (item.revokedAt) return { label: t('common.revoked'), alarm: false }
  if (isExpired(item)) return { label: t('assets.expired'), alarm: true }
  return { label: t('assets.active'), alarm: false }
}

async function revealSecret(result: CreatedIngestToken, message: string) {
  created.value = result
  copied.value = false
  notice.value = message
  await fetchTokens()
  await nextTick()
  secretPanel.value?.focus()
}

function create() {
  const rawDays = String(days.value ?? '').trim()
  let expiresAt: string | undefined
  if (rawDays) {
    const parsed = Number(rawDays)
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 3650) {
      error.value = t('assets.enterAWholeNumberOf')
      return
    }
    expiresAt = new Date(Date.now() + parsed * 86_400_000).toISOString()
  }
  run(async () => {
    const payload = expiresAt ? { name: name.value, expiresAt } : { name: name.value }
    const result = await session.api<CreatedIngestToken>('services/' + serviceId + '/ingest-tokens', 'POST', payload)
    name.value = ''
    days.value = ''
    await revealSecret(result, t('assets.ciCdPushTokenCreated'))
  })
}

async function rotate(item: IngestToken) {
  if (!(await confirmAction({ title: t('assets.rotatePushToken'), message: t('assets.rotateTheOldTokenStops', { itemName: item.name }), confirmText: t('assets.rotateToken') }))) return
  run(async () => {
    const result = await session.api<CreatedIngestToken>(
      'services/' + serviceId + '/ingest-tokens/' + item.id + '/rotate',
      'POST',
      { version: item.version },
    )
    await revealSecret(result, t('assets.pushTokenRotated'))
  })
}

async function revoke(item: IngestToken) {
  if (!(await confirmAction({ title: t('assets.revokePushToken'), message: t('assets.revokeThisTokenStopsWorking', { itemName: item.name }), confirmText: t('assets.revokeToken') }))) return
  run(async () => {
    await session.api('services/' + serviceId + '/ingest-tokens/' + item.id, 'DELETE', { version: item.version })
    if (created.value?.id === item.id) created.value = undefined
    notice.value = t('assets.pushTokenRevoked')
    await fetchTokens()
  })
}

async function copy(text: string, token = false) {
  try {
    await navigator.clipboard.writeText(text)
    if (token) copied.value = true
    notice.value = token ? t('assets.tokenCopied') : t('assets.copied')
  } catch {
    error.value = token ? t('assets.theClipboardIsNotAvailable') : t('assets.copyExampleFailed')
  }
}
</script>

<template>
  <section class="ds-panel ingest-tokens">
    <h2>{{ t('assets.ciCdPushTokens') }}</h2>
    <p class="muted">{{ t('assets.letsHuskyOrACi') }}</p>
    <SuccessNotice v-model="notice" />
    <p v-if="error" role="alert">{{ error }}</p>

    <details>
      <summary>{{ t('assets.examplePushFromHuskyOr') }}</summary>
      <p>{{ t('assets.apiLocation', { api: origin + '/api/v1', id: serviceId }) }}</p>
      <p>{{ t('assets.snapshotExample') }}</p>
      <div class="curl-snippet">
        <div v-for="example in examples" :key="example">
          <pre class="mono"><code>{{ example }}</code></pre>
          <button type="button" class="quiet" @click="copy(example)">{{ t('assets.copyExample') }}</button>
        </div>
      </div>
    </details>

    <form class="create-form" @submit.prevent="create">
      <div class="grid">
        <label>{{ t('assets.tokenName') }}<input v-model.trim="name" maxlength="160" :placeholder="t('assets.forExampleGithubActions')" autocorrect="off" spellcheck="false" required /></label>
        <label>{{ t('assets.validForDaysOptional') }}<input v-model="days" type="number" min="1" max="3650" step="1" :placeholder="t('assets.leaveBlankForNoExpiry')" /></label>
      </div>
      <div><button class="primary" :disabled="busy">{{ t('assets.createPushToken') }}</button></div>
    </form>

    <div v-if="created" ref="secretPanel" class="secret-panel" role="status" tabindex="-1">
      <div class="row spread">
        <strong>{{ t('assets.newToken', { createdName: created.name }) }}</strong>
        <button type="button" class="quiet" @click="created = undefined">{{ t('assets.dismiss') }}</button>
      </div>
      <p class="secret-warning">{{ t('assets.thisTokenIsOnlyShown') }}</p>
      <div class="token-box">
        <code class="mono token-value">{{ created.token }}</code>
        <button type="button" class="quiet" @click="copy(created.token, true)">{{ copied ? t('assets.copied') : t('assets.copyToken') }}</button>
      </div>
    </div>

    <p v-if="loaded && !tokens.length" class="muted">{{ t('assets.noCiCdPushTokens') }}</p>
    <article v-for="item in tokens" :key="item.id" class="record">
      <div class="row spread">
        <div class="token-meta">
          <div class="row tags">
            <strong>{{ item.name }}</strong>
            <code class="mono">{{ item.tokenPrefix }}</code>
            <span class="ds-status" :data-tone="tokenStatus(item).alarm ? 'danger' : undefined">{{ tokenStatus(item).label }}</span>
          </div>
          <div class="row tags meta-line">
            <span>{{ t('assets.createdBy', { createdByName: item.createdBy.name }) }}</span>
            <span>{{ t('assets.created') }} <span class="mono">{{ time(item.createdAt) }}</span></span>
            <span>{{ t('assets.expires') }} <span class="mono">{{ item.expiresAt ? time(item.expiresAt) : t('assets.never') }}</span></span>
            <span>{{ t('assets.lastUsed') }} <span class="mono">{{ time(item.lastUsedAt) }}</span></span>
            <span v-if="item.revokedAt && item.revokedBy"><RichText :text="t('assets.revokedByOn', { revokedByName: item.revokedBy.name })"><template #at><span class="mono">{{ time(item.revokedAt) }}</span></template></RichText></span>
          </div>
        </div>
        <div v-if="!item.revokedAt" class="row">
          <button v-if="!isExpired(item)" type="button" class="quiet" :disabled="busy" @click="rotate(item)">{{ t('assets.rotate') }}</button>
          <button type="button" class="quiet" :disabled="busy" @click="revoke(item)">{{ t('common.revoke') }}</button>
        </div>
      </div>
    </article>
  </section>
</template>

<style scoped>
.ingest-tokens { overflow-x: visible; }
.create-form { margin-top: .75rem; }
.mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-variant-numeric: tabular-nums;
}
.secret-panel {
  margin-top: 1rem;
  padding: 12px 16px;
  border: 1px solid light-dark(#ecd59b, color-mix(in srgb, var(--ds-warning) 45%, transparent));
  border-radius: var(--radius-sm);
  background: light-dark(#fff8e6, var(--ds-warning-soft));
  max-width: 100%;
  min-width: 0;
}
.secret-warning { margin: .4rem 0 .6rem; color: light-dark(#6b4300, var(--ds-warning)); font-weight: 600; }
.token-box {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px 12px;
  max-width: 100%;
  min-width: 0;
}
.token-value {
  flex: 1 1 16rem;
  min-width: 0;
  max-width: 100%;
  padding: 8px 10px;
  border: 1px solid var(--rule);
  border-radius: var(--radius-sm);
  background: var(--color-surface);
  overflow-x: auto;
  overflow-wrap: anywhere;
}
.curl-snippet pre {
  margin: .4rem 0 0;
  padding: 10px 12px;
  border: 1px solid var(--rule);
  border-radius: var(--radius-sm);
  background: var(--color-surface);
  font-size: 12px;
  max-width: 100%;
  min-width: 0;
  overflow-x: auto;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.token-meta { flex: 1 1 18rem; min-width: 0; }
.meta-line { margin-top: 4px; }
</style>
