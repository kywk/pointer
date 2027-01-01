import { resolve } from 'node:path'
import { defineConfig, type Plugin } from 'vite'
import vue from '@vitejs/plugin-vue'
import { localeChunk } from './vite.locales.ts'

function demoRelativeBrandPlugin(): Plugin {
  const replaceBrand = (text: string) => text.replace(/(["'`])\/brand\//g, '$1./brand/')
  return {
    name: 'pointer-demo-relative-brand',
    renderChunk(code) {
      const next = replaceBrand(code)
      return next === code ? null : { code: next, map: null }
    },
    transformIndexHtml(html) {
      return replaceBrand(html)
    },
  }
}

export default defineConfig({
  base: './',
  define: {
    'import.meta.env.VITE_DEMO_MODE': JSON.stringify('1'),
  },
  plugins: [
    vue({ template: { compilerOptions: { isCustomElement: tag => tag === 'search' } } }),
    demoRelativeBrandPlugin(),
  ],
  build: {
    outDir: 'dist-demo',
    emptyOutDir: true,
    rolldownOptions: {
      input: resolve(import.meta.dirname, 'demo.html'),
      output: { codeSplitting: { groups: [localeChunk] } },
    },
  },
})
