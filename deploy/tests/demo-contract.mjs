// Every read the demo site answers must match contracts/openapi.yaml.
// Run after installing deploy/tests dependencies: node deploy/tests/demo-contract.mjs
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import SwaggerParser from '@apidevtools/swagger-parser'
import Ajv from 'ajv'

const spec = await SwaggerParser.parse(fileURLToPath(new URL('../../contracts/openapi.yaml', import.meta.url)))
const store = new Map()
globalThis.sessionStorage = {
  getItem: key => store.get(key) ?? null, setItem: (key, value) => store.set(key, value), removeItem: key => store.delete(key),
}
globalThis.window = { fetch, location: { origin: 'https://pointer.invalid' } }
const { installDemoFetch } = await import('../../apps/web/src/demoFetch.ts')
installDemoFetch()

// OpenAPI 3.0 nullable also applies to allOf and $ref, which Ajv does not read.
function plain(schema) {
  if (Array.isArray(schema)) return schema.map(plain)
  if (!schema || typeof schema !== 'object') return schema
  const { nullable, ...rest } = Object.fromEntries(Object.entries(schema).map(([key, value]) =>
    [key, key === '$ref' ? value.replace('#/', 'spec#/') : plain(value)]))
  return nullable === true ? { anyOf: [rest, { type: 'null' }] } : rest
}
const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: false })
ajv.addSchema({ $id: 'spec', components: { schemas: plain(spec.components.schemas) } })

async function call(path, method = 'GET', body) {
  const response = await window.fetch('/api/v1/' + path, { method, body: body && JSON.stringify(body) })
  return { status: response.status, json: response.headers.get('content-type')?.includes('json'), text: await response.text() }
}

// The demo has nothing to open here, and says so.
const absent = ['/api/v1/services/{id}/comparison', '/api/v1/services/{id}/sboms/ingest/jobs/{jobId}', '/api/v1/intelligence/imports/{id}']
const failures = new Set()
let checked = 0
for (const role of ['system_admin', 'security_admin', 'team_owner', 'developer', 'viewer']) {
  await call('sessions', 'POST', { name: role })
  const some = async (path, pick = item => item.id) => JSON.parse((await call(path)).text).items.map(item => String(pick(item)))
  const known = { vulnerabilities: await some('vulnerabilities', v => v.key), sboms: await some('services/1/sboms') }
  for (const name of ['services', 'projects', 'sources', 'alerts', 'assessments', 'documents', 'notifications', 'deliveries',
    'watchlists', 'components', 'digests', 'articles']) known[name] = await some(name)
  known['notification-policies'] = await some('notification-policies', p => p.scope + '/' + p.id)

  for (const [route, item] of Object.entries(spec.paths)) {
    const schema = item.get?.responses['200']?.content?.['application/json']?.schema
    if (!schema || !route.startsWith('/api/v1/')) continue
    const path = route.slice('/api/v1/'.length)
    const values = path.includes('{') ? known[path.split('/')[0]] ?? ['1'] : ['']
    const validate = ajv.compile(plain(schema))
    for (const value of values) {
      const url = path.replace('{scope}/{id}', value).replace(/\{(id|key)\}/, encodeURIComponent(value))
        .replace('{kind}', 'teams').replace(/\{\w+\}/g, '1')
      const { status, json, text } = await call(url)
      checked++
      if (absent.includes(route)) assert.equal(status, 404, route)
      else if (status !== 200) failures.add(`${route} HTTP ${status}`)
      // Reports are also offered as Markdown or PDF.
      else if (json && !validate(JSON.parse(text))) {
        for (const e of validate.errors) {
          failures.add([route, e.instancePath.replace(/\/\d+/g, '/*'), e.message, e.params.additionalProperty ?? e.params.allowedValues ?? ''].join(' '))
        }
      }
    }
  }
}
assert.deepEqual([...failures], [])

// A change is either kept or refused. It never only looks saved.
await call('sessions', 'POST', { name: 'system_admin' })
const read = async path => JSON.parse((await call(path)).text)
const source = (await read('sources')).items[0]
assert.equal((await call('sources/1', 'PUT', { version: source.version, enabled: false, intervalMinutes: 45 })).status, 200)
assert.equal((await call('sources/1', 'PUT', { version: source.version, enabled: true, intervalMinutes: 60 })).status, 409)
assert.deepEqual((await read('sources')).items.filter(s => s.id === 1).map(s => [s.enabled, s.intervalMinutes]), [[false, 45]])
const policy = { version: 0, accounts: [4], mail: false, mailboxes: [], slackChannel: null, popups: true }
assert.equal((await call('notification-policies/service/2', 'PUT', policy)).status, 200)
assert.deepEqual((await read('notification-policies/service/2')).people.map(p => p.id), [4])
assert.equal((await call('notification-policies/service/2', 'DELETE', { version: 1 })).status, 200)
assert.equal((await read('notification-policies/service/2')).inherited, true)
assert.equal((await call('admin/retention', 'PUT', {})).status, 403)
console.log(checked, 'demo responses OK')
