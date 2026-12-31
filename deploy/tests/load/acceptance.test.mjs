import assert from 'node:assert/strict'
import { checks, referenceCandidate } from './acceptance.mjs'
import { handoff } from './handoff.mjs'

const result = {
  pool: { requests: 10, measured: 10 }, failures: [],
  groups: ['list', 'home', 'detail', 'browser'].map(name => ({ name, count: 1, p95: name === 'list' ? 2000 : 3000, errors: 0 })),
  arrived: [1, 100, 1000].map(reach => ({ reach, services: reach, expected: reach, missing: 0, wrong: 0,
    first_hit: '2026-12-01T00:00:00Z', first_attempt: '2026-12-01T00:01:00Z',
    matching_seconds: 300, first_delivery_seconds: 60, deliveries: 1, unsent: 0, undelivered: 0 })),
}
const pass = r => Object.values(checks(r)).every(Boolean)
assert.ok(pass(result))
for (const bad of [{ arrived: [] }, { groups: result.groups.slice(1) }, { failures: [{}] }]) {
  assert.ok(!pass({ ...result, ...bad }))
}
for (const bad of [{ matching_seconds: null }, { first_delivery_seconds: null }, { first_delivery_seconds: 60.001 }, { first_hit: null }, { first_attempt: null }, { unsent: 1 },
  { matching_seconds: 301 }, { deliveries: 0 }, { wrong: 1 }]) {
  assert.ok(!pass({ ...result, arrived: [{ ...result.arrived[0], ...bad }, ...result.arrived.slice(1)] }))
}
const full = { ...result, mode: 'ssh', injectionsInWindow: true, clientHost: 'reader', stationHost: 'site', users: 50, minutes: 30, elapsedMs: 1800000 }
assert.ok(referenceCandidate(full))
for (const trial of [{ mode: 'local' }, { injectionsInWindow: false }, { clientHost: 'site' }, { users: 49 }, { minutes: 1 }, { elapsedMs: 1799999 }, { arrived: [] }]) {
  assert.ok(!referenceCandidate({ ...full, ...trial }))
}

const config = { origin: 'https://127.0.0.1:18443', sessions: { 1: 'synthetic-cookie' }, ca: 'public-cert', minutes: 1, runId: 'trial' }
const remote = handoff({ ...config, sql: ['psql'], admin: {}, seed: 'private', feeds: '/private' }, 'load-reader')
assert.deepEqual(JSON.parse(remote.input), config)
assert.ok(remote.args.includes('127.0.0.1:18443:127.0.0.1:18443'))
assert.ok(!JSON.stringify([remote.args, remote.env]).includes(config.sessions[1]))
assert.equal(handoff(config).command, process.execPath)
assert.throws(() => handoff(config, '-oProxyCommand=x'))
assert.throws(() => handoff({ ...config, origin: 'http://127.0.0.1:18443' }, 'load-reader'))
console.log('Load thresholds and handoff OK')
