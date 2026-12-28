// Standalone UI regression against apps/web/dist. No server or real accounts.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright-core'

const dist = fileURLToPath(new URL('../../apps/web/dist/', import.meta.url))
const origin = 'https://pointer.invalid'
const at = '2026-12-25T02:15:00Z'
const list = (items = []) => ({ items, total: items.length, nextCursor: null })
const alerts = ['範例訂單服務', '範例報表服務', '範例庫存服務'].map((name, i) => ({
  id: i + 1, state: ['open', 'working', 'acknowledged'][i], kind: 'build', standing: 'affected',
  service: { id: i + 1, name }, vulnerability: { id: i + 1, key: 'CVE-2099-1000' + i },
  urgency: i ? 'daily' : 'immediate', score: 9.8 - i, kev: !i, openedAt: at,
  assignee: i ? { id: i, name: i === 1 ? '測試人員' : '範例維運' } : null,
  versions: [{ id: 1, name: 'demo-12', version: '1.2.0', changedAt: at, state: 'affected', sbomId: 1 }],
}))
const overview = {
  role: 'team', alerts: { immediate: 1, other: 2, waiting: 1, assigned: 1, items: alerts },
  progress: { states: { open: 1, working: 1, acknowledged: 1 },
    items: [{ ...alerts[1], affected: ['1.2.0'], exited: [] }] },
  inventory: { services: 3, comparison: 'done', missing: 0, incomplete: 0, items: [] },
  news: { kind: 'related', articles: [], vulnerabilities: alerts.map(a => ({
    ...a.vulnerability, score: a.score, kev: a.kev, confirmed: true, products: ['Demo Library'],
    publishedAt: at, updatedAt: at, articles: 2,
  })) },
  sources: { enabled: 3, overdue: [], failing: 0, latest: at }, unconfirmed: list(),
}

async function exercise(browser, width, height) {
  const page = await browser.newPage({ viewport: { width, height }, reducedMotion: 'reduce' })
  page.setDefaultTimeout(5000)
  const errors = []
  page.on('pageerror', e => errors.push(e.message))
  let signedIn = false
  let roles = ['system_admin']
  let acknowledged = false
  let failSearch = true
  await page.route('**/*', async route => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/v1/')) {
      const path = request.isNavigationRequest() ? 'index.html' : url.pathname.slice(1)
      return route.fulfill({ path: dist + path })
    }
    const key = url.pathname.slice(8)
    const reply = (json, status = 200) => route.fulfill({ json, status })
    switch (key) {
      case 'status': return reply({ version: 'dev', status: 'ready' })
      case 'sessions/options': return reply({ oidc: true, csrf: 'fixture' })
      case 'sessions': return request.postDataJSON().name === 'demo'
        ? reply({ mfaRequired: true }) : reply({ message: '帳號或密碼錯誤。' }, 401)
      case 'sessions/mfa': signedIn = true; return reply({ mfaRequired: false })
      case 'sessions/current': signedIn = false; return reply({})
      case 'me': return signedIn ? reply({ id: 1, name: '測試人員', roles, memberships: [] }) : reply({}, 401)
      case 'overview': return reply(roles.includes('security_admin') ? {
        ...overview, role: 'security', alerts: { immediate: 0, other: 0, waiting: 0, assigned: 0, items: [] },
        news: { ...overview.news, kind: 'major', vulnerabilities: overview.news.vulnerabilities.slice(0, 1) },
        inventory: { ...overview.inventory, comparison: 'missing', missing: 3 },
        teams: [{ team: { id: 1, name: '範例團隊' }, unfinished: 0, immediate: 0, waiting: 0, accepted: 0, before: 0 }],
      } : overview)
      case 'notifications/status': return reply({ unread: 120, popups: 0 })
      case 'articles': case 'documents': case 'vulnerabilities':
      case 'components': case 'deliveries': case 'assessments':
      case 'sources': case 'digests': case 'alerts/1/activities': return reply(list())
      case 'alerts':
        if (url.searchParams.get('q') && failSearch) {
          failSearch = false
          return reply({ message: '查詢暫時失敗。' }, 503)
        }
        return reply(list(url.searchParams.get('q') ? alerts.slice(0, 1) : alerts))
      case 'alerts/1': return reply({ ...alerts[0], actions: acknowledged ? ['start'] : ['acknowledge'],
        state: acknowledged ? 'acknowledged' : 'open', version: 1, requests: [], blockers: [{ code: 'still_affected' }], conflicts: [] })
      case 'alerts/1/actions': acknowledged = request.postDataJSON().action === 'acknowledge'; return reply({})
      case 'admin/retention': return reply({ version: 1, sources: [], inventories: 90, articles: 30,
        digests: 90, alerts: 365, audit: 365, notifications: 90, runs: 30, nextRun: at })
      default: errors.push(key); return reply({}, 404)
    }
  })
  const button = name => page.getByRole('button', { name, exact: true })
  const link = name => page.getByRole('link', { name, exact: true })
  const menu = button('更多功能')
  const primary = button('主要導覽')
  const collapse = button('收合側欄')
  const expand = button('展開側欄')
  const rail = page.locator('.rail')
  const sidebarNav = page.locator('#sidebar-nav')
  const mobile = width <= 960
  async function check(scene) {
    await page.evaluate(() => document.fonts.ready)
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), scene + width)
    assert.deepEqual(errors, [])
    if (process.env.SCREENS) await page.screenshot({ path: process.env.SCREENS + '/pointer-' + scene + '-' + width + '.png' })
  }
  await page.goto(origin)
  await link('使用企業帳號登入').waitFor()
  await page.locator('.poster img').evaluate(img => img.decode())
  const name = page.getByLabel('帳號', { exact: true })
  assert.equal(await name.evaluate(el => el.offsetHeight), 48)
  await check('login')
  for (const user of ['invalid', 'demo']) {
    await name.fill(user)
    await page.getByLabel('密碼').fill('fixture')
    await button('登入').click()
    if (user === 'invalid') {
      await page.getByRole('alert').waitFor()
      await check('error')
    }
  }
  const verification = page.getByLabel('驗證器的六位數代碼')
  assert.ok(await verification.evaluate(el => el === document.activeElement))
  await verification.fill('123456')
  await button('驗證').click()
  await page.getByText('待處理告警', { exact: true }).waitFor()
  await page.locator('.count').waitFor({ state: 'attached' })
  assert.ok((await page.locator('.count').innerText()).includes('99+'))
  assert.equal(await page.locator('.ring strong').innerText(), '3')
  await check('home')

  if (mobile) {
    await sidebarNav.waitFor({ state: 'hidden' })
    assert.equal(await primary.getAttribute('aria-expanded'), 'false')
    await page.evaluate(() => localStorage.setItem('pointer.sidebar', 'compact'))
    await primary.click()
    await sidebarNav.waitFor({ state: 'visible' })
    assert.equal(await primary.getAttribute('aria-expanded'), 'true')
    assert.equal(await page.evaluate(() => localStorage.getItem('pointer.sidebar')), 'compact')
    await check('nav')

    await menu.focus()
    await page.keyboard.press('Enter')
    await page.keyboard.press('Tab')
    assert.ok(await link('登入安全').evaluate(el => el === document.activeElement))
    await check('menu')
    // Esc closes #personal first without closing the modal drawer, restoring focus to 更多功能.
    await page.keyboard.press('Escape')
    await link('登入安全').waitFor({ state: 'hidden' })
    assert.ok(await menu.evaluate(el => el === document.activeElement))
    await sidebarNav.waitFor({ state: 'visible' })
    // Second Esc closes the modal drawer and restores focus to 主要導覽.
    await page.keyboard.press('Escape')
    await sidebarNav.waitFor({ state: 'hidden' })
    assert.equal(await primary.getAttribute('aria-expanded'), 'false')
    assert.ok(await primary.evaluate(el => el === document.activeElement))
    assert.equal(await page.evaluate(() => localStorage.getItem('pointer.sidebar')), 'compact')
    await page.evaluate(() => localStorage.removeItem('pointer.sidebar'))

    if (width === 960 || width === 390) {
      await primary.click()
      await sidebarNav.waitFor({ state: 'visible' })
      await page.setViewportSize({ width: 1280, height })
      await page.locator('dialog.rail-drawer[open]').waitFor({ state: 'detached' })
      await page.setViewportSize({ width, height })
    }
  } else {
    const initialBox = await rail.boundingBox()
    const activeBorder = await page.locator('.side-link.current').evaluate(el => getComputedStyle(el).borderLeftWidth)
    assert.equal(activeBorder, '0px')
    if (width >= 1280) {
      assert.equal(Math.round(initialBox.width), 248)
      assert.equal(await collapse.getAttribute('aria-expanded'), 'true')
      await collapse.click()
      assert.equal(Math.round((await rail.boundingBox()).width), 68)
      assert.equal(await page.evaluate(() => localStorage.getItem('pointer.sidebar')), 'compact')
      if (width === 1440 || width === 1280) {
        await page.reload()
        await expand.waitFor()
        assert.equal(Math.round((await rail.boundingBox()).width), 68)
      }
      await expand.click()
      assert.equal(Math.round((await rail.boundingBox()).width), 248)
      assert.equal(await page.evaluate(() => localStorage.getItem('pointer.sidebar')), 'expanded')
      await page.evaluate(() => localStorage.removeItem('pointer.sidebar'))
    } else {
      assert.equal(Math.round(initialBox.width), 68)
      assert.equal(await expand.getAttribute('aria-expanded'), 'false')
      const alertsLink = link('告警與處理')
      assert.equal(await alertsLink.getAttribute('aria-label'), '告警與處理')
      assert.equal(await alertsLink.getAttribute('title'), '告警與處理')
      await alertsLink.hover()
      assert.equal(await alertsLink.evaluate(el => getComputedStyle(el, '::after').content), '"告警與處理"')
      await link('軟體資產').focus()
      await page.keyboard.press('Tab')
      assert.ok(await alertsLink.evaluate(el => el === document.activeElement))
      assert.equal(await alertsLink.evaluate(el => getComputedStyle(el, '::after').content), '"告警與處理"')
      await check('collapsed')
    }

    await menu.focus()
    await page.keyboard.press('Enter')
    await page.keyboard.press('Tab')
    assert.ok(await link('登入安全').evaluate(el => el === document.activeElement))
    await check('menu')
    if (width === 1024) await page.setViewportSize({ width: 1280, height })
    else await page.keyboard.press('Escape')
    await link('登入安全').waitFor({ state: 'hidden' })
    assert.ok(await menu.evaluate(el => el === document.activeElement))
    if (width === 1024) await page.setViewportSize({ width, height })
  }

  if (width === 1440) {
    await menu.click()
    await page.locator('h1').click({ position: { x: 4, y: 8 } })
    await link('登入安全').waitFor({ state: 'hidden' })
    assert.ok(await menu.evaluate(el => el === document.activeElement))
  }
  if (width === 390) {
    await primary.click()
    await sidebarNav.waitFor({ state: 'visible' })
    await page.mouse.click(340, 200)
    await sidebarNav.waitFor({ state: 'hidden' })
    assert.ok(await primary.evaluate(el => el === document.activeElement))
  }

  if (mobile) await primary.click()
  await link('告警與處理').click()
  await page.getByText('共 3 筆告警').waitFor()
  if (width <= 640) {
    const timing = await page.getByLabel('處理時機').boundingBox()
    const kind = await page.getByLabel('類型').boundingBox()
    assert.equal(timing.y, kind.y)
    assert.ok((await button('篩選').boundingBox()).width >= timing.width + kind.width)
  }
  await check('alerts')
  await page.getByLabel('漏洞編號').fill(alerts[0].vulnerability.key)
  await button('篩選').click()
  await page.getByText('查詢暫時失敗。').waitFor()
  assert.equal(await page.locator('article.record').count(), 0)
  await button('重試查詢').click()
  await page.getByText('共 1 筆告警').waitFor()
  await link('清除條件').click()
  await page.getByText('共 3 筆告警').waitFor()
  assert.equal(await page.getByLabel('漏洞編號').inputValue(), '')
  await page.goBack()
  await page.getByText('共 1 筆告警').waitFor()
  assert.equal(await page.getByLabel('漏洞編號').inputValue(), alerts[0].vulnerability.key)
  await page.locator('article.record a').click()
  await button('接手').waitFor()
  assert.equal(await link('告警').getAttribute('aria-current'), 'true')
  await check('detail')
  await button('接手').click()
  await button('開始處理').waitFor()
  if (mobile) await primary.click()
  await link('Pointer').click()
  await page.locator('h1').getByText('總覽').waitFor()
  if (width === 1440 || width === 390) {
    for (const [path, unit] of [
      ['news', '篇'], ['vulnerabilities', '個漏洞'], ['kev', '個漏洞'],
      ['intelligence', '筆情資'], ['components', '個元件'], ['deliveries', '筆派送'],
      ['assessments?service=7&verdict=suspected', '筆判定'],
    ]) {
      await page.goto(origin + '/' + path)
      await page.getByText('共 0 ' + unit, { exact: true }).waitFor()
      await check(path.split('?')[0])
    }
    await link('清除條件').click()
    await page.waitForURL(origin + '/assessments?service=7')
    await page.getByText('只顯示指定的服務。').waitFor()
    await page.goto(origin + '/security')
    await page.getByRole('heading', { name: '登入安全' }).waitFor()
    assert.equal((await page.locator('.topbar-title').innerText()).trim(), '登入安全')
  }
  if (width === 1440) {
    await page.goto(origin + '/retention')
    await button('儲存').click()
    const success = page.getByText('已儲存，下次清理時生效。')
    await success.waitFor()
    await check('success')
    await success.waitFor({ state: 'hidden' })
  }
  if (width === 1440 || width === 390) {
    roles = ['security_admin']
    await page.goto(origin)
    await page.getByText('公司風險尚未評估。', { exact: true }).waitFor()
    assert.equal(await page.getByText('目前沒有待處理的告警。').count(), 0)
    await page.getByRole('cell', { name: '範例團隊' }).waitFor()
    await check('security')
    if (mobile) await primary.click()
    assert.equal(await link('系統管理').getAttribute('href'), '/retention')
    roles = []
    await page.reload()
    if (mobile) {
      await primary.waitFor()
      await primary.click()
    } else {
      await menu.waitFor()
    }
    assert.equal(await link('系統管理').count(), 0)
    if (mobile) {
      await page.keyboard.press('Escape')
      await sidebarNav.waitFor({ state: 'hidden' })
    }
    await page.goto(origin + '/accounts')
    await page.getByText('無管理權限。').waitFor()
  }
  if (mobile) await primary.click()
  await menu.click()
  await button('登出').click()
  await name.waitFor()
  assert.deepEqual(errors, [])
  await page.close()
  console.log(width, height, 'OK')
}

const browser = await chromium.launch({ executablePath: process.env.CHROME })
try {
  for (const [w, h] of [[1440,900],[390,844],[1920,1080],[1280,800],[1024,768],[960,700],[640,400],[320,568]]) {
    await exercise(browser, w, h)
  }
} finally { await browser.close() }
