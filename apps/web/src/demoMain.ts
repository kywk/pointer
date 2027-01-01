import { createApp } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import { createPinia } from 'pinia'
import { installDemoFetch } from './demoFetch'
import { localeReady, locales, setLocale } from './i18n'
import App from './App.vue'
import { preloadPages } from './chunks'
import { routes, scrollBehavior } from './routes'
import './main.css'
import './dogstack.css'

const params = new URLSearchParams(location.search)
const preview = window.parent !== window && params.has('preview')
if (preview) {
  // The page around the preview sets its language. ?lang= pins the first one,
  // so nothing is stored for the standalone demo.
  window.addEventListener('message', event => {
    if (event.origin !== location.origin || event.source !== window.parent ||
        event.data?.type !== 'pointer:locale') return
    const lang = event.data.locale
    if (locales.some(({ tag }) => tag === lang)) setLocale(lang)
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

const app = createApp(App).use(createPinia()).use(router)
localeReady.then(() => app.mount('#app'))
