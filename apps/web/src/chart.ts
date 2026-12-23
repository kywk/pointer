// Whole numbers for a count axis, from zero to at least the largest value.
export function ticksFor(largest: number) {
  const rough = Math.max(1, largest) / 4
  const size = 10 ** Math.floor(Math.log10(rough))
  const step = Math.max(1, [1, 2, 5, 10].map(n => n * size).find(n => n >= rough)!)
  return Array.from({ length: Math.ceil(Math.max(1, largest) / step) + 1 }, (_, i) => i * step)
}
