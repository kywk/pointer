// What a list or page showed last. Coming back shows it at once, at the former
// scroll position, while the current state is fetched. The entries belong to
// one sign-in, so nobody sees what another account left behind.
const LIMIT = 30
const kept = new WeakMap<object, Map<string, unknown>>()

export function recall<T>(owner: object | undefined, key: string): T | undefined {
  return owner && kept.get(owner)?.get(key) as T | undefined
}

export function remember(owner: object | undefined, key: string, value: unknown) {
  if (!owner) return
  let entries = kept.get(owner)
  if (!entries) kept.set(owner, entries = new Map())
  entries.delete(key)
  entries.set(key, value)
  if (entries.size > LIMIT) entries.delete(entries.keys().next().value!)
}
