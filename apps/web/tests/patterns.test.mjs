import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { test } from 'node:test'

// A browser compiles a pattern with the v flag and ignores one it cannot read,
// so a broken pattern accepts everything without a word.
test('browsers can read every input pattern', () => {
  const source = new URL('../src/', import.meta.url)
  let found = 0
  for (const name of readdirSync(source).filter(name => name.endsWith('.vue'))) {
    for (const [, pattern] of readFileSync(new URL(name, source), 'utf8').matchAll(/\spattern="([^"]+)"/g)) {
      found++
      assert.doesNotThrow(() => new RegExp(`^(?:${pattern})$`, 'v'), name)
    }
  }
  assert.ok(found)
})
