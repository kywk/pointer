import type { Named } from './session'

export type Kind = 'teams' | 'projects' | 'services'
export type OrganizationItem = Named & { version: number; disabledAt: string | null; canManage: boolean; team: Named | null; project?: Named | null }
export const kindNames: Record<Kind, string> = { teams: '團隊', projects: '專案', services: '服務' }
