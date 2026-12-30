import { after } from 'node:test'
import { createServer } from 'vite'

// One server per test file loads the sources as the build would. It opens no
// port, so files can run at the same time.
const vite = await createServer({
  logLevel: 'error',
  optimizeDeps: { noDiscovery: true },
  server: { middlewareMode: true, watch: null, hmr: false, ws: false },
})
after(() => vite.close())

export const load = path => vite.ssrLoadModule('/src/' + path)
