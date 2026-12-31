<script setup lang="ts">
import { useId } from 'vue'
import { localeFailed, useI18n, type LocaleKey } from './i18n'
import { THEMES, useTheme } from './theme'

// Theme and language, always together: in the account menu, and before sign-in.
const { locale, setLocale, supportedLocales, t } = useI18n()
const { theme, setTheme } = useTheme()
const uid = useId()
const names: Record<(typeof supportedLocales)[number], LocaleKey> = { 'zh-TW': 'locale.zhTW', en: 'locale.en' }
</script>

<template>
  <div class="ds-pref">
    <span :id="uid + '-theme'">{{ t('theme.label') }}</span>
    <div class="ds-switch" role="group" :aria-labelledby="uid + '-theme'">
      <button v-for="value in THEMES" :key="value" type="button" class="ds-option" :aria-pressed="theme === value" @click="setTheme(value)">{{ t(('theme.' + value) as LocaleKey) }}</button>
    </div>
  </div>
  <div class="ds-pref">
    <span :id="uid + '-locale'">{{ t('locale.label') }}</span>
    <div class="ds-switch" role="group" :aria-labelledby="uid + '-locale'">
      <button v-for="value in supportedLocales" :key="value" type="button" class="ds-option" :lang="value" :aria-pressed="locale === value" @click="setLocale(value)">{{ t(names[value]) }}</button>
    </div>
    <p v-if="localeFailed" class="failed" role="alert">{{ t('locale.failed') }}</p>
  </div>
</template>

<style scoped>
.failed { flex: 1 0 100%; margin: 0; }
</style>
