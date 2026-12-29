import assert from 'node:assert/strict'

const panel = 'M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2ZM9 3v18'
const leftArrow = 'm6-12-3 3 3 3'
const rightArrow = 'm4-12 3 3-3 3'

export async function checkSidebarToggle(root, expanded) {
  const name = expanded ? '收合側欄' : '展開側欄'
  const toggle = root.getByRole('button', { name, exact: true, expanded })
  const box = await toggle.boundingBox()
  assert.deepEqual([box.width, box.height], [36, 36])
  assert.equal(await toggle.getAttribute('title'), name)
  assert.deepEqual(await toggle.locator('svg').evaluate(svg => {
    const { width, height } = svg.getBoundingClientRect()
    const attrs = ['aria-hidden', 'viewBox', 'fill', 'stroke', 'stroke-width', 'stroke-linecap', 'stroke-linejoin']
    return [width, height, ...attrs.map(key => svg.getAttribute(key)), svg.querySelector('path').getAttribute('d')]
  }), [22, 22, 'true', '0 0 24 24', 'none', 'currentColor', '1.8', 'round', 'round',
    panel + (expanded ? leftArrow : rightArrow)])
}
