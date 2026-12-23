import { chromium } from 'playwright-core'
import assert from 'node:assert/strict'

const [url, version, state] = process.argv.slice(2)
const browser = await chromium.launch({ channel: process.env.CHROME_CHANNEL || 'chrome' })
try {
  const page = await browser.newPage({ baseURL: url, ignoreHTTPSErrors: true })
  const response = page.waitForResponse(r => r.url() === url + '/api/v1/status')
  await page.goto('/')
  assert.equal((await response).status(), state === 'up' ? 200 : 503)
  const status = page.getByRole('status').first()
  await status.getByText(state === 'up' ? 'API 已就緒' : '暫時無法連線').waitFor({timeout: 8000})
  if (state === 'up') assert.ok((await status.innerText()).includes(version))
  else await page.getByRole('button', {name: '重新檢查'}).click()
  console.log('Browser status OK', state)
} finally {
  await browser.close()
}
