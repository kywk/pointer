import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// Vue does not list the standard search element yet and would drop its content.
export default defineConfig({
  plugins: [vue({ template: { compilerOptions: { isCustomElement: tag => tag === 'search' } } })],
})
