// Writes the files that the synthetic public site serves.
import { execFileSync } from 'node:child_process'
import { mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

export const vectors = {
  '6.9': 'CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:H/I:L/A:N',
  '7.0': 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H',
  '8.9': 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:L',
  '9.0': 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H',
}

export function site(root) {
  const put = (path, body) => {
    const file = join(root, path)
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, typeof body === 'string' ? body : JSON.stringify(body), { mode: 0o644 })
    return file
  }
  // Publishes OSV records as an archive with a change list, newest first.
  const osv = (path, records) => {
    const files = records.map(r => put(path + '/' + r.id + '.json', r))
    rmSync(join(root, path, 'all.zip'), { force: true })
    execFileSync('python3', ['-m', 'zipfile', '-c', join(root, path, 'all.zip'), ...files])
    const changes = records.map(r => r.modified + ',' + r.id).sort().reverse()
    put(path + '/modified_id.csv', changes.join('\n') + '\n')
  }
  return { put, osv, remove: path => rmSync(join(root, path)) }
}

export const advisory = (id, { modified, score, aliases = [], affected = [], summary = id, references = [] }) => ({
  id, modified, published: '2026-12-01T00:00:00Z', summary, aliases, affected, references,
  severity: score ? [{ type: 'CVSS_V3', score: vectors[score] }] : [],
})
