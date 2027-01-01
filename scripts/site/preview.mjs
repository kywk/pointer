// Run after building _site and installing deploy/tests dependencies.
import assert from 'node:assert/strict'
import { checkSidebarToggle } from '../../deploy/tests/sidebar-toggle.mjs'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'

const { chromium } = createRequire(new URL('../../deploy/tests/package.json', import.meta.url))('playwright-core')
const site = fileURLToPath(new URL('../../_site/', import.meta.url))
const origin = 'https://pointer.invalid'

async function checkTypography(page, width, lang) {
  const root = width >= 1280 ? '.frame-bar' : '#mobileDrawer'
  const nav = page.locator(root)
  const github = nav.locator('a[href="https://github.com/kywk/pointer"]')
  assert.deepEqual(await github.evaluate(a => [...a.children].map(el => el.localName)), ['svg', 'span'])
  assert.equal(await github.innerText(), 'GitHub')
  for (const icon of await nav.locator('a svg').all()) {
    assert.deepEqual(await icon.evaluate(el => {
      const css = getComputedStyle(el)
      return [css.width, css.height, css.margin]
    }), ['18px', '18px', '0px'])
  }

  const family = 'Inter, "Noto Sans TC", "PingFang TC", "Microsoft JhengHei", system-ui, sans-serif'
  for (const el of await page.locator('body, button, input, select, textarea, .frame-bar a, #mobileDrawer a, #preview [role=tab]').all()) {
    const actual = await el.evaluate(node => {
      const css = getComputedStyle(node)
      return [css.fontFamily, css.fontSynthesis, css.textRendering, css.webkitFontSmoothing]
    })
    assert.deepEqual(actual, [family, 'weight style small-caps', 'auto', 'auto'])
  }
  const metrics = width >= 1280 ? [
    ['.frame-brand', 20, '700', 34], ['.frame-links a', 14, '600', 40],
    ['.frame-actions > a', 14, '600', 36], ['.frame-actions .locale-switch', 14, '400', 36],
    ['.frame-actions button', 12, '600', 30],
  ] : [
    ['.drawer-brand', 20, '700', 44], ['.drawer-nav a', 14, '600', 44],
    ['.drawer-foot a', 14, '600', 40], ['.drawer-locale button', 12, '600', 30],
  ]
  for (const [selector, size, weight, height] of metrics) {
    const elements = await page.locator(selector).all()
    assert.ok(elements.length, selector)
    for (const el of elements) {
      const actual = await el.evaluate(node => {
        const css = getComputedStyle(node)
        return [css.fontSize, css.fontWeight, css.lineHeight, css.letterSpacing, node.offsetHeight]
      })
      assert.deepEqual(actual, [size + 'px', weight, size * 16 / 10 + 'px',
        size === 20 ? '-0.5px' : 'normal', height], selector)
    }
  }

  // Compare the same glyphs at identical coordinates with explicit native rasterization.
  const actual = await nav.screenshot({
    animations: 'disabled',
    path: process.env.SCREENS && process.env.SCREENS + '/type-' + width + '-' + lang + '.png',
  })
  const reference = await nav.screenshot({ animations: 'disabled', style: `
    ${root}, ${root} * {
      font-family: ${family} !important;
      font-synthesis: weight style small-caps !important;
      text-rendering: auto !important;
      -webkit-font-smoothing: auto !important;
    }` })
  assert.ok(actual.equals(reference), `Native text mismatch: ${width} ${lang}`)
}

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
      await page.locator('html[lang="' + lang + '"]').waitFor({ state: 'attached' })
      if (width < 1280) {
        const colors = await page.locator('.drawer-nav a').evaluateAll(links =>
          links.map(link => getComputedStyle(link).color))
        assert.deepEqual(colors, Array(4).fill('rgb(255, 255, 255)'))
      }
      if (width === 1440 || width === 390) await checkTypography(page, width, lang)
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
    if (width === 1440) {
      await checkSidebarToggle(frame, (await frame.locator('.rail').boundingBox()).width === 248)
      assert.equal(await frame.locator('.side-link').last().getAttribute('href'), '#/retention')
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
  await page.setViewportSize({ width: 1440, height: 900 })
  const toggle = page.locator('.topbar-toggle')
  const menu = page.locator('.utility-trigger')
  const panel = page.locator('#personal')
  const capture = async name => {
    if (process.env.SCREENS) await page.screenshot({ path: process.env.SCREENS + '/' + name + '.png' })
  }
  for (const [role, admin] of [
    ['system_admin', '/accounts'], ['security_admin', '/retention'],
    ['team_owner', null], ['developer', null], ['viewer', null],
  ]) {
    await page.selectOption('#demo-identity', role)
    await page.click('form > button')
    await page.locator('.layer-1').waitFor()
    const links = page.locator('#sidebar-nav a')
    const expected = ['/', '/news', '/services', '/alerts', '/notifications']
    if (admin) expected.push(admin)
    for (const expanded of [true, false]) {
      assert.deepEqual(await links.evaluateAll(nodes => nodes.map(a => a.hash.slice(1))), expected)
      assert.equal(await page.locator('.side-link.current[aria-current]').getAttribute('href'), '#/')
      await checkSidebarToggle(page, expanded)
      const rail = await page.locator('.rail').boundingBox()
      assert.equal(rail.width, expanded ? 248 : 68)
      if (role === 'security_admin') {
        await page.mouse.move(1000, 10)
        await page.locator('.brand img').evaluate(img => img.decode())
        await capture(expanded ? 'open' : 'collapsed')
      }
      await menu.click()
      await panel.waitFor()
      const box = await panel.boundingBox()
      assert.deepEqual([box.x, box.width], expanded ? [14, 220] : [76, 240])
      assert.ok(box.y >= 0 && box.y + box.height <= 900)
      if (expanded && role === 'security_admin') await capture('menu')
      await page.keyboard.press('Escape')
      await page.locator('.utility-trigger:focus[aria-expanded=false]').waitFor()
      await toggle.click()
    }
    if (role === 'viewer') {
      for (const [width, height, compact] of [[1440, 280, false], [1440, 240, true], [390, 280, false]]) {
        await page.setViewportSize({ width, height })
        if (compact) await toggle.press('Space')
        if (width === 390) await page.getByRole('button', { name: '主要導覽' }).press('Enter')
        await menu.press('Enter')
        await panel.waitFor()
        assert.ok(await panel.evaluate(el => {
          const box = el.getBoundingClientRect()
          return box.top >= 0 && box.bottom <= innerHeight && box.right <= innerWidth &&
            el.scrollHeight > el.clientHeight && el.scrollWidth <= el.clientWidth
        }))
        await panel.locator(':scope > button').focus()
        assert.ok(await panel.evaluate(el => el.scrollTop > 0))
        if (compact) {
          assert.equal((await panel.boundingBox()).x, 76)
          await page.locator('.topbar-title').click()
          await panel.waitFor({ state: 'hidden' })
          await toggle.press('Space')
          continue
        }
        await page.keyboard.press('Escape')
        if (width === 390) {
          await page.keyboard.press('Escape')
          await page.locator('.topbar-toggle:focus[aria-expanded=false]').waitFor()
        }
      }
      await page.setViewportSize({ width: 1440, height: 900 })
      await page.locator('.rail-host').waitFor()
    }
    await menu.click()
    await panel.locator(':scope > button').click()
    await page.locator('#demo-identity').waitFor()
    console.log(role, 'OK')
  }
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
