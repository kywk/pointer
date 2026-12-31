// Runs in the page. Lists text below 4.5:1 (3:1 when large) and field borders below 3:1 against what is painted behind them.
export const lowContrast = () => {
  const pen = document.createElement('canvas').getContext('2d', { willReadFrequently: true })
  const rgba = color => {
    pen.clearRect(0, 0, 1, 1)
    pen.fillStyle = color
    pen.fillRect(0, 0, 1, 1)
    const [r, g, b, a] = pen.getImageData(0, 0, 1, 1).data
    return [r, g, b, a / 255]
  }
  const over = (top, under) => top.slice(0, 3).map((v, i) => v * top[3] + under[i] * (1 - top[3]))
  const luminance = rgb => {
    const [r, g, b] = rgb.map(v => (v /= 255) <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4)
    return .2126 * r + .7152 * g + .0722 * b
  }
  const ratio = (a, b) => {
    const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x)
    return (high + .05) / (low + .05)
  }
  const behind = el => {
    const layers = []
    for (let at = el; at; at = at.parentElement) {
      const layer = rgba(getComputedStyle(at).backgroundColor)
      if (layer[3]) layers.push(layer)
      if (layer[3] === 1) break
    }
    return layers.reduceRight((under, layer) => over(layer, under), rgba(getComputedStyle(document.documentElement).backgroundColor))
  }
  const found = new Set()
  const note = (el, what, value) => found.add(`${what} ${value.toFixed(2)} ${el.tagName}.${el.className} ${el.textContent.trim().slice(0, 30)}`)
  for (const el of document.body.querySelectorAll('*')) {
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) || el.closest('svg, :disabled, option')) continue
    const css = getComputedStyle(el)
    if ([...el.childNodes].some(n => n.nodeType === 3 && n.data.trim())) {
      const under = behind(el), size = parseFloat(css.fontSize)
      const value = ratio(over(rgba(css.color), under), under)
      if (value < (size >= 24 || (size >= 18.6 && css.fontWeight >= 700) ? 3 : 4.5)) note(el, 'text', value)
    }
    if (el.matches('input:not([type=checkbox], [type=radio]), select, textarea')) {
      const under = behind(el.parentElement)
      const value = ratio(over(rgba(css.borderTopColor), under), under)
      if (value < 3) note(el, 'border', value)
    }
  }
  return [...found]
}
