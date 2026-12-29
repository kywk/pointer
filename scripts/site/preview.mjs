// Run after building _site and installing deploy/tests dependencies.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const { chromium } = createRequire(new URL('../../deploy/tests/package.json', import.meta.url))('playwright-core')
const site = fileURLToPath(new URL('../../_site/', import.meta.url))
const origin = 'https://pointer.invalid'
const browser = await chromium.launch({ executablePath: process.env.CHROME })
try {
  const page = await browser.newPage({ reducedMotion: 'reduce' })
  page.setDefaultTimeout(5000)
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  await page.route('**/*', route => {
    const url = new URL(route.request().url())
    if (url.origin !== origin || !url.pathname.startsWith('/pointer/')) {
      errors.push(url.href)
      return route.abort()
    }
    const path = url.pathname.slice('/pointer/'.length)
    return route.fulfill({ path: site + path + (url.pathname.endsWith('/') ? 'index.html' : '') })
  })
  await page.goto(origin + '/pointer/#preview')
  const assets = await page.locator('link[rel=stylesheet], script[src]').evaluateAll(nodes =>
    nodes.map(node => node.getAttribute('href') || node.getAttribute('src')))
  assert.deepEqual(assets, ['styles.css', 'frame.css', 'app.js'].map(file => {
    const version = createHash('sha256').update(readFileSync(site + file)).digest('hex').slice(0, 12)
    return './' + file + '?v=' + version
  }))
  assert.deepEqual(await page.locator('.frame-bar > *').evaluateAll(nodes => nodes.map(node => node.className)),
    ['frame-brand', 'frame-links', 'frame-actions', 'frame-toggle'])
  const frame = page.frameLocator('#preview-panel iframe')
  for (const width of [1920, 1440, 1280, 1279, 1024, 960, 901, 900, 640, 390, 320]) {
    await page.setViewportSize({ width, height: width === 320 ? 568 : width === 1440 ? 900 : 844 })
    for (const lang of ['en', 'zh-TW']) {
      assert.equal(await page.isVisible('.frame-links'), width >= 1280)
      assert.equal(await page.isVisible('.frame-actions'), width >= 1280)
      assert.equal(await page.isVisible('.frame-toggle'), width < 1280)
      if (width < 1280) {
        await page.click('.frame-toggle')
        assert.equal(await page.locator('#mobileDrawer').evaluate(el => el.getBoundingClientRect().right), width)
        assert.ok(await page.isVisible('#mobileDrawer a[href="./demo/"]'))
        assert.ok(await page.isVisible('#mobileDrawer a[href*="github.com"]'))
      }
      await page.click('[data-locale="' + lang + '"]:visible')
      if (width < 1280) {
        await page.keyboard.press('Escape')
        await page.locator('.frame-toggle:focus[aria-expanded=false]').waitFor()
      }
      assert.deepEqual(await page.locator('.cv-grid strong').allTextContents(), lang === 'en'
        ? ['Affected package', 'Confirmed call', 'Verify the fix']
        : ['受影響的套件', '確認呼叫', '驗證修補'])
      assert.equal(await page.locator('.cv-grid').evaluate(el => getComputedStyle(el).listStyleType), 'none')
      assert.equal(await page.locator('.feature-tabs [aria-selected=true]').evaluate(el =>
        getComputedStyle(el).borderBottom), '3px solid rgb(168, 66, 70)')
      await page.locator('#tab-overview').focus()
      await frame.locator('html[lang="' + lang + '"] main h1').waitFor()
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
      const style = selector => page.locator(selector).first().evaluate(el => {
        const css = getComputedStyle(el)
        return [css.fontSize, css.fontWeight]
      })
      assert.deepEqual(await style('html'), ['16px', '400'])
      assert.deepEqual(await style('body'), ['14px', '400'])
      assert.deepEqual(await style('.frame-brand'), ['20px', '700'])
      assert.deepEqual(await style('.hero-lead'), ['15.68px', '400'])
      assert.deepEqual(await style('.btn-lg'), ['14px', '600'])
      assert.deepEqual(await style('.locale-btn'), ['12px', '600'])
      assert.deepEqual(await style('#tab-overview'), ['14.4px', '600'])
      assert.deepEqual(await style('code'), ['13px', '400'])
      assert.deepEqual(await style('.frame-links a'), ['14px', '600'])
      assert.deepEqual(await style('.drawer-nav a'), ['14px', '600'])
      assert.deepEqual(await style('.code-copy'), ['14px', '600'])
      const mark = await page.locator('.frame-brand img').evaluate(el => {
        const css = getComputedStyle(el)
        return [css.width, css.height, css.padding, css.borderRadius, css.backgroundColor, css.boxShadow]
      })
      assert.deepEqual(mark, ['34px', '34px', '0px', '10px', 'rgba(0, 0, 0, 0)', 'rgba(255, 255, 255, 0.7) 0px 0px 0px 1.5px'])
      assert.equal(await page.locator('.site-header').evaluate(el => el.offsetHeight), 64)
      const size = Math.min(width - 48, 1280)
      const bounds = await page.locator('header > .site-frame, main > section > .site-frame, footer > .site-frame')
        .evaluateAll(nodes => nodes.map(el => [el.offsetLeft, el.offsetWidth]))
      assert.deepEqual(bounds, Array(7).fill([Math.round((width - size) / 2), size]))
      const visual = await page.locator('.hero-visual').boundingBox()
      assert.ok(Math.abs(visual.width - (width <= 900 ? size : (size - 48) * 0.45)) < 0.1)
      assert.ok(Math.abs(visual.x + visual.width - (width + size) / 2) < 0.1)
    }
    console.log(width, 'OK')
    if (![1440, 390, 320].includes(width)) continue
    for (const [key, id, title] of [
      ['Home', 'overview', '總覽'], ['ArrowRight', 'report', 'CVE-2026-21408'],
      ['End', 'alerts', '告警與處理'], ['ArrowLeft', 'report', 'CVE-2026-21408'],
      ['Home', 'overview', '總覽'],
    ]) {
      await page.keyboard.press(key)
      await frame.locator('main h1').filter({ hasText: title }).waitFor()
      assert.ok(await page.locator('#tab-' + id + ':focus[aria-selected=true]').count())
      if (process.env.SCREENS) await page.locator('#preview').screenshot({ path: process.env.SCREENS + '/site-' + width + '-' + id + '.png' })
    }
    await page.click('#tab-alerts')
    await frame.locator('.filters select').nth(1).selectOption('immediate')
    await frame.getByText('清除條件').waitFor()
    assert.equal(await frame.getByText(/情資更新已逾期/).count(), 0)
    await frame.locator('main a[href$="/alerts/1"]').first().click()
    await page.locator('#tab-report[aria-selected=true]').waitFor()
    await page.click('#tab-overview')
  }
  await page.click('#preview a[href="./demo/"]')
  await page.locator('#demo-identity').waitFor()
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
