import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import { createPinia } from 'pinia'
import { installDemoFetch } from './demoFetch'
import { locale, normalizeLocale } from './i18n'
import App from './App.vue'
import { preloadPages } from './chunks'
import { routes, scrollBehavior } from './routes'
import './main.css'
import './dogstack.css'

const params = new URLSearchParams(location.search)
const preview = window.parent !== window && params.has('preview')
if (preview) {
  // Keep the standalone demo's persisted preference independent.
  function applyPreviewLocale(lang: string | null) {
    locale.value = normalizeLocale(lang)
    document.documentElement.lang = locale.value
  }
  applyPreviewLocale(params.get('lang'))
  window.addEventListener('message', event => {
    if (event.origin !== location.origin || event.source !== window.parent ||
        event.data?.type !== 'pointer:locale') return
    const lang = event.data.locale
    if (lang === 'en' || lang === 'zh-TW') applyPreviewLocale(lang)
  })
}
installDemoFetch(preview)

const router = createRouter({ history: createWebHashHistory(), scrollBehavior, routes })
preloadPages(router)

if (preview) {
  router.afterEach((to, _from, failure) => {
    if (!failure) window.parent.postMessage({ type: 'pointer:preview', path: to.path }, location.origin)
  })
}

createApp(App).use(createPinia()).use(router).mount('#app')
