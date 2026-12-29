// Run after building _site and installing deploy/tests dependencies.
import assert from 'node:assert/strict'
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
  const frame = page.frameLocator('#preview-panel iframe')
  for (const width of [1920, 1440, 1280, 1121, 1024, 960, 640, 390, 320]) {
    await page.setViewportSize({ width, height: width === 320 ? 568 : 844 })
    for (const lang of ['en', 'zh-TW']) {
      await page.click('[data-locale="' + lang + '"]')
      await page.locator('#tab-overview').focus()
      await frame.locator('html[lang="' + lang + '"] main h1').waitFor()
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width)
      const style = selector => page.locator(selector).first().evaluate(el => {
        const css = getComputedStyle(el)
        return [css.fontSize, css.fontWeight]
      })
      assert.deepEqual(await style('html'), ['16px', '400'])
      assert.deepEqual(await style('body'), ['14px', '400'])
      assert.deepEqual(await style('.brand-link'), ['20px', '750'])
      assert.deepEqual(await style('.hero-lead'), ['15.68px', '400'])
      assert.deepEqual(await style('.btn-lg'), ['14px', '600'])
      assert.deepEqual(await style('.locale-btn'), ['12px', '600'])
      assert.deepEqual(await style('#tab-overview'), ['14.4px', '600'])
      assert.deepEqual(await style('code'), ['13px', '400'])
      assert.deepEqual(await style('.desktop-nav a'), ['14px', '600'])
      assert.deepEqual(await style('.drawer-nav a'), ['14px', '600'])
      assert.deepEqual(await style('.code-copy'), ['14px', '600'])
      const mark = await page.locator('.brand-link img').evaluate(el => {
        const css = getComputedStyle(el)
        return [css.width, css.height, css.padding, css.borderRadius, css.backgroundColor, css.boxShadow]
      })
      assert.deepEqual(mark, ['34px', '34px', '0px', '10px', 'rgba(0, 0, 0, 0)', 'rgba(255, 255, 255, 0.75) 0px 0px 0px 1.5px'])
      assert.equal(await page.locator('.site-header').evaluate(el => el.offsetHeight), 64)
      assert.equal(await page.locator('.hero-grid').evaluate(el => el.offsetWidth), Math.min(width - 48, 1280))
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
