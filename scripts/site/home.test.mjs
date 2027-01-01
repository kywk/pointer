import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { runInNewContext } from 'node:vm'

const read = file => readFileSync(new URL('../../site/' + file, import.meta.url), 'utf8')
const html = read('index.html')
const script = read('app.js')
const manifest = JSON.parse(read('locales/manifest.json'))
const dict = Object.fromEntries(manifest.locales.map(({ tag }) => [tag, JSON.parse(read(`locales/${tag}/site.json`))]))
const topologies = runInNewContext(script.match(/const topologies = (\{[^}]*\});/)[1].replace(/^/, '(') + ')')

test('English HTML matches both the default dictionary and accessible labels', () => {
  assert.deepEqual(Object.keys(dict.en).sort(), Object.keys(dict['zh-TW']).sort())
  for (const [, key, text] of html.matchAll(/data-i18n="([^"]+)">([^<]*)</g)) {
    assert.ok(dict['zh-TW'][key], key)
    assert.equal(text.replaceAll('&amp;', '&'), dict.en[key], key)
  }
  for (const [, label, key] of html.matchAll(/aria-label="([^"]+)" data-label="([^"]+)"/g)) {
    assert.equal(label, dict.en[key], key)
    assert.ok(dict['zh-TW'][key], key)
  }
  for (const [, href, key] of html.matchAll(/href="([^"]+)" data-i18n-href="([^"]+)"/g)) assert.equal(href, dict.en[key], key)
  for (const [, alt, key] of html.matchAll(/alt="([^"]+)"\s+data-i18n-alt="([^"]+)"/g)) assert.equal(alt, dict.en[key], key)
  for (const { tag, short } of manifest.locales) assert.equal(html.split(`data-locale="${tag}"`).length, 3, short)
  assert.ok(html.includes(`<title>${dict.en['page.title']}</title>`))
  assert.ok(html.includes(`name="description" content="${dict.en['page.description']}"`))
})

test('homepage keeps demo first, one example and optional technical details', () => {
  const section = id => html.split(`id="${id}"`)[1].split('</section>')[0]
  assert.deepEqual([...section('top').matchAll(/href="([^"]+)"/g)].map(m => m[1]), ['./demo/', '#quickstart'])
  assert.equal(dict.en['nav.quickstart'], 'Deployment Check')
  assert.equal(dict['zh-TW']['nav.quickstart'], '部署預檢')
  assert.equal(html.match(/data-i18n="nav.quickstart"/g).length, 4)
  assert.equal(section('core-value').match(/<li>/g).length, 3)
  for (const id of ['workflow', 'topologies']) {
    assert.ok(section('modules').includes(`<details id="${id}">`))
  }
  for (const [, id] of html.matchAll(/href="#([^"]+)"/g)) assert.ok(html.includes(`id="${id}"`))
  const preview = section('preview')
  assert.equal(preview.match(/role="tablist"/g).length, 1)
  assert.deepEqual([...preview.matchAll(/data-route="([^"]+)"/g)].map(m => m[1]), ['/', '/alerts/1', '/alerts'])
  assert.equal(preview.match(/aria-controls="preview-panel"/g).length, 3)
  assert.ok(preview.includes('href="./demo/"'))
  assert.deepEqual([...html.matchAll(/data-topo="([^"]+)"/g)].map(m => m[1]), Object.keys(topologies))
  assert.ok(html.includes(`>${topologies.allinone}</p>`))
})

test('only frame.css sets website text rendering, including root and controls', () => {
  const css = read('styles.css').replace(/\/\*[\s\S]*?\*\//g, '')
  assert.doesNotMatch(css, /(?:font-synthesis[\w-]*|font-smoothing|text-rendering)\s*:/i)
  assert.doesNotMatch(css, /--font-sans|(?:font|font-family)\s*:[^;{}]*sans-serif/i)
})
