// The name that the server gives a file, without any directory.
export function filenameFromDisposition(header: string | null, fallback: string) {
  if (!header) return fallback
  const encoded = /filename\*\s*=\s*utf-8''([^;\r\n]+)/i.exec(header)?.[1]
  const plain = /filename\s*=\s*"([^"\r\n]+)"/i.exec(header) ?? /filename\s*=\s*([^;\r\n]+)/i.exec(header)
  let name = (encoded ?? plain?.[1] ?? '').trim().replace(/^["']|["']$/g, '')
  if (encoded) {
    try { name = decodeURIComponent(name) } catch { /* The raw name still serves. */ }
  }
  return name.split(/[/\\]/).pop()?.trim() || fallback
}

export function saveFile(content: Blob, filename: string) {
  const url = URL.createObjectURL(content)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.style.display = 'none'
  document.body.appendChild(link)
  try {
    link.click()
  } finally {
    link.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
}
