import { t } from './i18n'
export type BundleImport = {
  id: number; jobId: number; name: string; size: number; state: string; errorCode: string | null
  detail: { present?: number | null; base?: number; source?: string; document?: string; fingerprint?: string; coveredTo?: string }
  createdBy: string; createdAt: string; finishedAt: string | null; appliedAt: string | null; repeats: number | null; signer: string | null
  result: { added: number; revised: number; unchanged: number; repeated: boolean } | null
  bundle: {
    id: string; series: string; version: number; base: number; createdAt: string; coveredTo: string | null; documents: number
    sources: { name: string; kind: string; url: string; coveredFrom: string | null; coveredTo: string | null; collectedAt: string; documents: number }[]
  } | null
}
export type Signer = { id: number; name: string; fingerprint: string; addedBy: string; addedAt: string; revokedAt: string | null }

// Every refusal says what to do next.
export function refusalOf({ errorCode, detail }: BundleImport): string {
  switch (errorCode) {
    case 'missing_base': return detail.present
      ? t('intelligence.versionIsMissingTheCurrent', { base: detail.base, present: detail.present })
      : t('intelligence.noBundleOfThisSeries')
    case 'bundle_outdated': return t('intelligence.theBundleIsOlderThan', { present: detail.present })
    case 'source_outdated': return t('intelligence.theCoverageDateOfIs', { source: detail.source })
    case 'source_online': return t('intelligence.isBeingUpdatedOnlineDisable', { source: detail.source })
    case 'source_name_taken': return t('intelligence.anotherSourceNamedExistsWith', { source: detail.source })
    case 'untrusted_signer': return t('intelligence.theSignerIsNotTrusted', { fingerprint: detail.fingerprint })
    case 'invalid_signature': return t('intelligence.theSignatureDoesNotMatch')
    case 'bundle_damaged': return t('intelligence.theContentDoesNotMatch')
    case 'bundle_format': return t('intelligence.thisFileIsNotA', { document: detail.document ? t('intelligence.ofCouldNotBeRead', { source: detail.source, document: detail.document }) : '' })
    case 'bundle_unsupported': return t('intelligence.theBundleFormatIsNewer')
    case 'bundle_conflict': return t('intelligence.aBundleWithTheSame')
    case 'storage': return t('intelligence.notEnoughTemporaryStorageFree')
    default: return t('intelligence.somethingWentWrongDuringProcessing')
  }
}
