import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import { createPinia } from 'pinia'
import App from './App.vue'
import { preloadPages, recoverMissingPages } from './chunks'
import { localeReady } from './i18n'
import { routes, scrollBehavior } from './routes'
import './main.css'
import './dogstack.css'

const router = createRouter({ history: createWebHistory(), scrollBehavior, routes })
recoverMissingPages(router)
preloadPages(router)
const app = createApp(App).use(createPinia()).use(router)
localeReady.then(() => app.mount('#app'))
