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
      ? `缺少版本 ${detail.base}，目前為版本 ${detail.present}。請先匯入中間的資料包，或在連網主機以 --base ${detail.present} 重新製作增量包，也可改用完整包。`
      : '尚未匯入過這一系列的資料包。請先匯入完整包。'
    case 'bundle_outdated': return `資料包比目前的版本 ${detail.present} 舊。請改用較新的資料包。`
    case 'source_outdated': return `「${detail.source}」的涵蓋日期早於目前資料。請在連網主機更新後重新製作。`
    case 'source_online': return `「${detail.source}」正在連網更新。請先到情資來源停用它，再匯入資料包。`
    case 'source_name_taken': return `已有另一個名為「${detail.source}」的來源，網址不同。請在連網主機的來源設定改用其他名稱。`
    case 'untrusted_signer': return `簽署者不受信任，金鑰指紋 ${detail.fingerprint}。確認來源後，請資安管理者登錄這把公鑰。`
    case 'invalid_signature': return '簽章不符，內容可能遭到更動。請重新取得資料包。'
    case 'bundle_damaged': return '內容與清單不符，檔案可能在移轉時損壞。請重新複製。'
    case 'bundle_format': return '檔案不是有效的離線情資包' + (detail.document ? `，「${detail.source}」的 ${detail.document} 無法讀取` : '') + '。請確認檔案或重新製作。'
    case 'bundle_unsupported': return '資料包的格式比目前的 Pointer 新。請先更新 Pointer。'
    case 'bundle_conflict': return '相同識別碼的資料包已匯入過，但內容不同。請確認來源並重新製作。'
    case 'storage': return '暫存空間不足。請清出空間後重新上傳。'
    default: return '處理時發生錯誤，請重新上傳。若仍失敗，請查看伺服器日誌。'
  }
}
