<script setup lang="ts">
import { computed, onServerPrefetch, shallowRef, watch } from 'vue'
import { useSession } from './session'
import { time } from './labels'
import { messageOf } from './useTask'
import type { SurfaceStatus } from './codeUsage'
import { t } from './i18n'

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
      <h3 id="surface-section-title">{{ t('intelligence.extractedByAiFromPublic') }}</h3>
      <span class="ds-status">{{ t('intelligence.publicIntelAi') }}</span>
    </div>

    <p v-if="error" role="alert">{{ error }}</p>
    <p v-else-if="busy" role="status">{{ t('intelligence.loadingAffectedFunctionality') }}</p>
    <template v-else-if="effective">
      <p v-if="effective.outdated" role="status" class="warning">
        {{ t('intelligence.theSourceHasChangedSinceThisExtraction') }}
      </p>

      <p v-if="effective.state === 'waiting'" role="status">
        {{ t('intelligence.extractingTheAffectedFunctionalityReload') }}
      </p>
      <p v-else-if="effective.state === 'failed'" class="muted">
        {{ t('intelligence.theAffectedFunctionalityCouldNot') }}
      </p>
      <p v-else-if="effective.state === 'off' || effective.state === 'none' || !effective.items.length" class="muted">
        {{ t('intelligence.affectedFunctionalityNotExtractedYet') }}
      </p>

      <div v-else class="surface-list">
        <article v-for="item in effective.items" :key="item.id" class="record">
          <div class="row spread">
            <strong><code>{{ item.packageKey }}</code></strong>
            <div class="row tags">
              <span class="ds-status" :data-tone="item.status === 'insufficient' ? 'warning' : undefined">
                {{ item.status === 'insufficient' ? t('intelligence.notEnoughDetail') : t('intelligence.extracted') }}
              </span>
              <span v-if="typeof item.confidence === 'number'" class="num">
                {{ t('intelligence.confidence', { confidence: Math.round(item.confidence * 100) }) }}
              </span>
              <span>{{ item.provider }} · {{ item.generator }}</span>
              <span>{{ time(item.generatedAt) }}</span>
            </div>
          </div>

          <p v-if="item.status === 'insufficient'" class="muted">
            {{ t('intelligence.notEnoughDetailThePublic') }}
          </p>
          <template v-else>
            <p v-if="item.summary" class="summary">{{ item.summary }}</p>
            <dl class="surface-grid">
              <dt>{{ t('intelligence.affectedModules') }}</dt>
              <dd>
                <span v-if="!item.affectedModules.length" class="muted">{{ t('intelligence.notSpecified') }}</span>
                <ul v-else class="chips">
                  <li v-for="mod in item.affectedModules" :key="mod"><code>{{ mod }}</code></li>
                </ul>
              </dd>

              <dt>{{ t('intelligence.affectedFunctionsSymbols') }}</dt>
              <dd>
                <span v-if="!item.affectedSymbols.length" class="muted">{{ t('intelligence.notSpecified') }}</span>
                <ul v-else class="chips">
                  <li v-for="sym in item.affectedSymbols" :key="sym"><code>{{ sym }}</code></li>
                </ul>
              </dd>

              <dt>{{ t('intelligence.triggerConditions') }}</dt>
              <dd>{{ item.requiredConditions || t('intelligence.noFurtherConditionsStated') }}</dd>
            </dl>
          </template>

          <div v-if="item.citations.length" class="citations">
            <strong>{{ t('intelligence.sources') }}</strong>
            <ul>
              <li v-for="c in item.citations" :key="c.documentId + '-' + c.revisionId + '-' + c.number">
                <span>{{ t('intelligence.level8', { number: c.number, source: c.source, trust: c.trust }) }}</span>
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
