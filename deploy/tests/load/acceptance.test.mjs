import assert from 'node:assert/strict'
import { checks } from './acceptance.mjs'
const result = {
  pool: { requests: 10, measured: 10 }, failures: [],
  groups: ['list', 'home', 'detail', 'browser'].map(name => ({ name, count: 1, p95: name === 'list' ? 2000 : 3000, errors: 0 })),
  arrived: [1, 100, 1000].map(reach => ({ reach, services: reach, expected: reach, missing: 0, wrong: 0,
    matching_seconds: 300, first_delivery_seconds: 60, deliveries: 1, unsent: 0, undelivered: 0 })),
}
const pass = r => Object.values(checks(r)).every(Boolean)
assert.ok(pass(result))
for (const bad of [{ arrived: [] }, { groups: result.groups.slice(1) }, { failures: [{}] }]) {
  assert.ok(!pass({ ...result, ...bad }))
}
for (const bad of [{ matching_seconds: null }, { first_delivery_seconds: null }, { first_delivery_seconds: 70.1 },
  { matching_seconds: 301 }, { deliveries: 0 }, { wrong: 1 }]) {
  assert.ok(!pass({ ...result, arrived: [{ ...result.arrived[0], ...bad }, ...result.arrived.slice(1)] }))
}
console.log('Load thresholds OK')
