import { fill, locale, serverEnglish } from './i18n'
import type { Overview } from './reading'

// In Chinese the words of the server stand. In English its codes are looked up,
// and a code without an entry keeps the original message.
export const errorText = (code: string, message: string) => locale.value === 'en' ? serverEnglish()!.errors[code] ?? message : message

type Issue = Overview['health']['issues'][number]
// The figures come from the same answer the server wrote the sentence from.
export function issueText(issue: Issue, { health, inventory, sources }: Pick<Overview, 'health' | 'inventory' | 'sources'>) {
  if (locale.value !== 'en') return issue.message
  const { issues } = serverEnglish()!
  const { agentUndetermined: undetermined, agentFailed: failed } = health
  switch (issue.kind) {
    case 'comparison': return inventory.comparison === 'done' ? issue.message : issues[`comparison_${inventory.comparison}`]
    case 'inventory': return fill(issues.inventory, { count: inventory.incomplete })
    case 'source':
      if (issue.severity === 'critical') return fill(issues.source_failing, { count: sources.failing })
      return sources.overdue.length ? fill(issues.source_overdue, { count: sources.overdue.length }) : issues.source_none
    case 'agent': return fill(undetermined && failed ? issues.agent_both : undetermined ? issues.agent_undetermined : issues.agent_failed, { undetermined, failed })
    default: return issue.message
  }
}
