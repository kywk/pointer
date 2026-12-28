import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createServer } from 'vite'

const vite = await createServer({ optimizeDeps: { noDiscovery: true }, server: { middlewareMode: true, watch: null, hmr: false } })
after(() => vite.close())

const {
  SIDEBAR_PREFERENCE_KEY,
  sections,
  visibleSections,
  isPageActive,
} = await vite.ssrLoadModule('/src/navigation.ts')

const admitsFor = roles => admin => {
  if (!admin) return true
  if (roles.includes('system_admin')) return true
  return admin === 'any' && roles.includes('security_admin')
}

test('SIDEBAR_PREFERENCE_KEY uses pointer.sidebar', () => {
  assert.equal(SIDEBAR_PREFERENCE_KEY, 'pointer.sidebar')
})

test('visibleSections filters sections and pages by role without mutating source sections', () => {
  const adminPageCount = sections.find(s => s.id === 'administration').pages.length

  const guest = visibleSections(admitsFor([]))
  assert.deepEqual(guest.map(s => s.id), ['overview', 'intelligence', 'inventory', 'alerts', 'notifications'])

  const member = visibleSections(admitsFor(['developer', 'team_owner']))
  assert.deepEqual(member.map(s => s.id), ['overview', 'intelligence', 'inventory', 'alerts', 'notifications'])

  const securityAdmin = visibleSections(admitsFor(['security_admin']))
  assert.deepEqual(securityAdmin.map(s => s.id), ['overview', 'intelligence', 'inventory', 'alerts', 'notifications', 'administration'])
  assert.deepEqual(securityAdmin.find(s => s.id === 'administration').pages.map(p => p.to), ['/retention'])

  const systemAdmin = visibleSections(admitsFor(['system_admin']))
  assert.deepEqual(systemAdmin.map(s => s.id), ['overview', 'intelligence', 'inventory', 'alerts', 'notifications', 'administration'])
  assert.equal(systemAdmin.find(s => s.id === 'administration').pages.length, adminPageCount)
  assert.equal(sections.find(s => s.id === 'administration').pages.length, adminPageCount)
})

test('isPageActive distinguishes exact pages, nested routes, prefix collisions, and listMeta', () => {
  assert.equal(isPageActive('/', '/'), 'page')
  assert.equal(isPageActive('/', '/alerts'), undefined)
  assert.equal(isPageActive('/alerts', '/alerts'), 'page')
  assert.equal(isPageActive('/alerts', '/alerts/42'), 'true')
  assert.equal(isPageActive('/services', '/services/3/sboms'), 'true')
  assert.equal(isPageActive('/notifications', '/notifications'), 'page')
  assert.equal(isPageActive('/notifications', '/notification-policies'), undefined)
  assert.equal(isPageActive('/alerts', '/alerts-archive'), undefined)
  assert.equal(isPageActive('/alerts', '/custom/1', '/alerts'), 'true')
  assert.equal(isPageActive('/assessments', '/custom/1', '/alerts'), undefined)
})
