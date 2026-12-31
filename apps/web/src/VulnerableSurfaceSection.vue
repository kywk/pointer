<script setup lang="ts">
import { computed, onServerPrefetch, shallowRef, watch } from 'vue'
import { useSession } from './session'
import { time } from './labels'
import { messageOf } from './useTask'
import type { SurfaceStatus } from './codeUsage'

const { vulnerabilityKey = '', surfaceStatus = undefined } = defineProps<{
  vulnerabilityKey?: string
  surfaceStatus?: SurfaceStatus | null
}>()

const session = useSession()
const loaded = shallowRef<SurfaceStatus>()
const busy = shallowRef(false)
const error = shallowRef('')

const effective = computed(() => (surfaceStatus !== undefined ? surfaceStatus : loaded.value ?? null))

function safeUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw)
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : null
  } catch {
    return null
  }
}

let initialLoad: Promise<unknown> | undefined
watch(
  () => [vulnerabilityKey, surfaceStatus] as const,
  ([key, provided]) => {
    if (provided !== undefined) {
      error.value = ''
      busy.value = false
      initialLoad = undefined
      return
    }
    loaded.value = undefined
    error.value = ''
    if (!key) {
      initialLoad = undefined
      return
    }
    busy.value = true
    initialLoad = (async () => {
      try {
        const answer = await session.api<SurfaceStatus>('vulnerabilities/' + encodeURIComponent(key) + '/surfaces')
        if (key === vulnerabilityKey) loaded.value = answer
      } catch (e) {
        if (key === vulnerabilityKey) error.value = messageOf(e)
      } finally {
        if (key === vulnerabilityKey) busy.value = false
      }
    })()
  },
  { immediate: true },
)
onServerPrefetch(() => initialLoad)
</script>

<template>
  <section class="ds-panel surface-section" aria-labelledby="surface-section-title">
    <div class="ds-panel-head">
      <h3 id="surface-section-title">公開情資 AI 萃取：受影響功能面</h3>
      <span class="ds-status">公開情資 AI</span>
    </div>

    <p v-if="error" role="alert">{{ error }}</p>
    <p v-else-if="busy" role="status">載入受影響功能面中…</p>
    <template v-else-if="effective">
      <p v-if="effective.outdated" role="status" class="warning">
        功能面萃取之後來源已有更新，請以最新公開公告為準。
      </p>

      <p v-if="effective.state === 'waiting'" role="status">
        正在萃取受影響功能面，完成後重新載入即可查看。
      </p>
      <p v-else-if="effective.state === 'failed'" class="muted">
        功能面萃取失敗，請參考公開公告原文並進行人工判定。
      </p>
      <p v-else-if="effective.state === 'off' || effective.state === 'none' || !effective.items.length" class="muted">
        尚未萃取受影響功能面
      </p>

      <div v-else class="surface-list">
        <article v-for="item in effective.items" :key="item.id" class="record">
          <div class="row spread">
            <strong><code>{{ item.packageKey }}</code></strong>
            <div class="row tags">
              <span class="ds-status" :data-tone="item.status === 'insufficient' ? 'warning' : undefined">
                {{ item.status === 'insufficient' ? '功能面資訊不足' : '已萃取功能面' }}
              </span>
              <span v-if="typeof item.confidence === 'number'" class="num">
                信心度 {{ Math.round(item.confidence * 100) }}%
              </span>
              <span>{{ item.provider }} · {{ item.generator }}</span>
              <span>{{ time(item.generatedAt) }}</span>
            </div>
          </div>

          <p v-if="item.status === 'insufficient'" class="muted">
            功能面資訊不足：公開公告未提供足夠的受影響模組、符號或觸發條件，請勿推測為不受影響。
          </p>
          <template v-else>
            <p v-if="item.summary" class="summary">{{ item.summary }}</p>
            <dl class="surface-grid">
              <dt>受影響模組</dt>
              <dd>
                <span v-if="!item.affectedModules.length" class="muted">未指定</span>
                <ul v-else class="chips">
                  <li v-for="mod in item.affectedModules" :key="mod"><code>{{ mod }}</code></li>
                </ul>
              </dd>

              <dt>受影響函式／符號</dt>
              <dd>
                <span v-if="!item.affectedSymbols.length" class="muted">未指定</span>
                <ul v-else class="chips">
                  <li v-for="sym in item.affectedSymbols" :key="sym"><code>{{ sym }}</code></li>
                </ul>
              </dd>

              <dt>觸發條件</dt>
              <dd>{{ item.requiredConditions || '未說明額外前置條件' }}</dd>
            </dl>
          </template>

          <div v-if="item.citations.length" class="citations">
            <strong>來源出處</strong>
            <ul>
              <li v-for="c in item.citations" :key="c.documentId + '-' + c.revisionId + '-' + c.number">
                <span>[{{ c.number }}] {{ c.source }}（{{ c.trust }} 級）· </span>
                <a v-if="safeUrl(c.url)" :href="safeUrl(c.url)!" target="_blank" rel="noopener noreferrer">{{ c.title }}</a>
                <span v-else>{{ c.title }}</span>
              </li>
            </ul>
          </div>
        </article>
      </div>
    </template>
  </section>
</template>

<style scoped>
h3 {
  font-size: 15px;
  margin: 0;
}

.num {
  font-variant-numeric: tabular-nums;
}

.summary {
  margin: 8px 0;
  white-space: pre-line;
}

.surface-grid {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  gap: 6px 14px;
  margin: 8px 0 0;
}

.chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  list-style: none;
  margin: 0;
  padding: 0;
}

.chips li {
  background: light-dark(#f1f4f8, var(--ds-dark-hover));
  padding: 2px 8px;
  border-radius: var(--radius-sm);
}

.citations {
  margin-top: 10px;
}

.citations ul {
  margin: 4px 0 0;
  padding-left: 1.2rem;
}

@media (max-width: 640px) {
  .surface-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
