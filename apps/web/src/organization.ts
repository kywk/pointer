import { labelMap } from './i18n'
import type { Named } from './session'

export type Kind = 'teams' | 'projects' | 'services'
export type OrganizationItem = Named & { version: number; disabledAt: string | null; canManage: boolean; team: Named | null; project?: Named | null }
export const kindNames: Record<Kind, string> = labelMap({ teams: 'assets.team2', projects: 'assets.project5', services: 'assets.service2' })
