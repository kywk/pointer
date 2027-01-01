<script setup lang="ts">
import { useId } from 'vue'
import { locale, localeFailed, locales, setLocale, t, type LocaleKey } from './i18n'
import { THEMES, useTheme } from './theme'

// Theme and language, always together: in the account menu, and before sign-in.
const { theme, setTheme } = useTheme()
const uid = useId()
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
      <button v-for="{ tag, name } in locales" :key="tag" type="button" class="ds-option" :lang="tag" :aria-pressed="locale === tag" @click="setLocale(tag)">{{ name }}</button>
    </div>
    <p v-if="localeFailed" class="failed" role="alert">{{ t('locale.failed') }}</p>
  </div>
</template>

<style scoped>
.failed { flex: 1 0 100%; margin: 0; }
</style>
