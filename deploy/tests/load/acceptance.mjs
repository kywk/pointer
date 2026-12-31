// Trial runs use the same thresholds. Only full reference runs qualify for review.
export function checks(result) {
  const { groups, pool, arrived, failures } = result
  const within = (n, max) => Number.isFinite(n) && n >= 0 && n <= max
  const p95 = name => groups.find(g => g.name === name)?.p95
  return {
    'pool timings recorded': pool.requests > 0 && pool.measured === pool.requests,
    'no failed request': failures.length === 0 && groups.every(g => g.errors === 0),
    'all operation types sampled': ['list', 'home', 'detail', 'browser'].every(name =>
      groups.some(g => g.name === name && g.count > 0 && Number.isFinite(g.p95))),
    'lists within 2 s': within(p95('list'), 2000),
    'home within 3 s': within(p95('home'), 3000) && within(p95('browser'), 3000),
    'every expected service and no other': arrived.length === 3 && arrived.every((a, i) =>
      a.reach === [1, 100, 1000][i] && a.services === a.reach && a.expected === a.reach &&
      a.missing === 0 && a.wrong === 0),
    'compared within 5 minutes': arrived.every(a => within(a.matching_seconds, 300)),
    'first delivery within 1 minute': arrived.every(a => a.deliveries > 0 && a.unsent === 0 &&
      within(a.first_delivery_seconds, 60) && a.undelivered === 0),
  }
}
