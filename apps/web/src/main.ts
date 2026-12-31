import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import { createPinia } from 'pinia'
import App from './App.vue'
import { preloadPages, recoverMissingPages } from './chunks'
import { routes, scrollBehavior } from './routes'
import './main.css'
import './dogstack.css'

const router = createRouter({ history: createWebHistory(), scrollBehavior, routes })
recoverMissingPages(router)
preloadPages(router)
createApp(App).use(createPinia()).use(router).mount('#app')
