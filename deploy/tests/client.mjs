// Shared by the acceptance scenarios. Every JSON answer is checked against the
// published contract, so the document and the server cannot drift apart.
import { request } from 'playwright-core'
import { createHmac, randomBytes } from 'node:crypto'
import assert from 'node:assert/strict'
import SwaggerParser from '@apidevtools/swagger-parser'
import Ajv from 'ajv'

export const random = () => randomBytes(32).toString('hex')
export const pause = ms => new Promise(resolve => setTimeout(resolve, ms))
export const sensitive = []

const adapt = schema => {
  if (Array.isArray(schema)) return schema.map(adapt)
  if (!schema || typeof schema !== 'object') return schema
  const { nullable, ...rest } = Object.fromEntries(Object.entries(schema).map(([k, v]) => [k, adapt(v)]))
  return nullable === true ? { anyOf: [{ type: 'null' }, rest] } : rest
}
const contract = await SwaggerParser.dereference(new URL('../../contracts/openapi.yaml', import.meta.url).pathname)
const ajv = new Ajv({ strict: false, validateFormats: false })
const operations = Object.entries(contract.paths).map(([path, methods]) => ({
  path: RegExp('^' + path.replace(/\{\w+\}/g, '[^/]+') + '$'), methods, checks: {},
}))
function conforms(method, path, status, body) {
  const operation = operations.find(o => o.path.test(path) && o.methods[method.toLowerCase()])
  assert.ok(operation, 'undocumented ' + method + ' ' + path)
  const check = operation.checks[method + status] ??= (() => {
    const responses = operation.methods[method.toLowerCase()].responses
    const response = responses[status] ?? (status >= 400 ? responses.default : undefined)
    assert.ok(response, 'undocumented status ' + status + ' for ' + method + ' ' + path)
    return ajv.compile(adapt(response.content['application/json'].schema))
  })()
  assert.ok(check(body), method + ' ' + path + ' ' + ajv.errorsText(check.errors))
}

export function enrollmentKey() {
  const seed = randomBytes(20)
  const bits = Array.from(seed, byte => byte.toString(2).padStart(8, '0')).join('')
  const totp = bits.match(/.{5}/g).map(chunk => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(chunk, 2)]).join('')
  sensitive.push(totp)
  return { seed: seed.toString('hex'), totp }
}

export function totp(hex) {
  const step = Buffer.alloc(8)
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)))
  const h = createHmac('sha1', Buffer.from(hex, 'hex')).update(step).digest()
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0')
}

export function clean(text) {
  for (const item of sensitive) if (text.includes(item)) throw Error('Sensitive response')
}

export async function client(origin) {
  const http = await request.newContext({ ignoreHTTPSErrors: true, baseURL: origin + '/api/v1/' })
  let csrf = ''
  async function api(path, data, status = 200, method = data ? 'POST' : 'GET', headers = {}, multipart) {
    const res = await http.fetch(path, { data, multipart, method, maxRedirects: 0, headers: {
      Origin: origin, 'X-CSRF-Token': csrf, ...headers,
    } })
    const text = await res.text()
    clean(text)
    const name = path.split('?')[0]
    assert.ok([status].flat().includes(res.status()), method + ' ' + name + ' got ' + res.status() + ', expected ' + status + ' ' + text.slice(0, 200))
    status = res.status()
    if (status === 302 || status === 303) return new URL(res.headers().location, origin)
    const result = JSON.parse(text)
    if (!name.startsWith('http')) conforms(method, '/api/v1/' + name, status, result)
    else if (status >= 400) assert.ok(result.requestId && result.code && result.message)
    if (status === 202 && result.jobId) assert.equal(res.headers().location, '/api/v1/jobs/' + result.jobId)
    if (result.csrf) csrf = result.csrf
    return result
  }
  api.cookie = async () => {
    const item = (await http.storageState()).cookies.find(c => c.name === '__Host-pointer')
    assert.ok(item.httpOnly && item.secure && item.sameSite === 'Lax')
    return item.name + '=' + item.value
  }
  api.browserState = () => http.storageState()
  api.login = async (name, password, seed) => {
    // A code works once, so a second sign-in may have to wait for the next one.
    for (let used = seed; used;) {
      if (Date.now() % 30000 > 28500) await pause(1600)
      assert.ok((await api('sessions', { name, password }, 202)).mfaRequired)
      used = (await api('sessions/mfa', { code: totp(seed) }, [200, 401])).code
      if (used) await pause(30050 - Date.now() % 30000)
    }
    if (!seed) await api('sessions', { name, password })
    await api('me')
    return api
  }
  api.job = async (id, expected = 'succeeded') => {
    const deadline = Date.now() + 40000
    for (;;) {
      const job = await api('jobs/' + id)
      if (job.state !== 'queued' && job.state !== 'running') {
        assert.equal(job.state, expected, JSON.stringify(job))
        return job
      }
      assert.ok(Date.now() < deadline, 'job did not finish ' + JSON.stringify(job))
      await pause(150)
    }
  }
  await api('sessions/options')
  return api
}
