export type Classification = {
  id: number
  name: string
  production: boolean
  source: 'inherited' | 'explicit'
  version: number
}
