#!/usr/bin/env node
// 文件檢查：相對連結與錨點可解析、中英文件成對、語言連結與標題結構一致。
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, normalize, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), '../..'))
// CI 映像沒有 git，直接走訪目錄。local/ 等本機內容不檢查。
const skipped = new Set(['.git', '.local', 'local', 'node_modules', 'dist', '_site', 'test-results', 'playwright-report'])
const files = []
function walk(folder) {
  for (const entry of readdirSync(join(root, folder), { withFileTypes: true })) {
    if (entry.isDirectory() && !skipped.has(entry.name)) walk(join(folder, entry.name))
    else if (entry.isFile() && entry.name.endsWith('.md')) files.push(join(folder, entry.name))
  }
}
walk('')
const problems = []
const report = (file, text) => problems.push(`${file}: ${text}`)

const cache = new Map()
function parse(file) {
  if (cache.has(file)) return cache.get(file)
  let fence = ''
  const lines = readFileSync(join(root, file), 'utf8').split('\n').map((line) => {
    const mark = line.match(/^\s*(```+|~~~+)/)?.[1]
    if (mark && !fence) { fence = mark; return '' }
    if (mark && mark.startsWith(fence)) { fence = ''; return '' }
    return fence ? '' : line
  })
  const headings = lines.flatMap((line) => {
    const match = line.match(/^(#{1,6})\s+(.*?)\s*#*$/)
    return match ? [{ level: match[1].length, text: match[2] }] : []
  })
  // GitHub 的標題錨點：小寫、去標點、空白換成連字號，重複時加序號。
  const anchors = new Set()
  for (const { text } of headings) {
    const slug = text.replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1').toLowerCase()
      .replace(/[^\p{L}\p{M}\p{N}\p{Pc}\- ]/gu, '').replace(/ /g, '-')
    let name = slug
    for (let index = 1; anchors.has(name); index++) name = `${slug}-${index}`
    anchors.add(name)
  }
  for (const [, id] of lines.join('\n').matchAll(/<a\s+(?:id|name)="([^"]+)"/g)) anchors.add(id)
  const result = { text: lines.join('\n'), headings, anchors }
  cache.set(file, result)
  return result
}

for (const file of files) {
  const text = parse(file).text.replace(/`[^`\n]*`/g, '')
  const targets = [...text.matchAll(/\]\(\s*<?([^\s)>]+)>?(?:\s+"[^"]*")?\s*\)/g), ...text.matchAll(/\s(?:href|src)="([^"]+)"/g)]
  for (const [, target] of targets) {
    if (/^[a-z][a-z\d+.-]*:|^\/\//i.test(target)) continue
    const [path, anchor] = target.split('#').map(decodeURIComponent)
    const linked = path ? normalize(join(dirname(file), path)) : file
    if (linked.startsWith('..') || !existsSync(join(root, linked))) report(file, `找不到連結目標 ${target}`)
    else if (anchor && linked.endsWith('.md') && !statSync(join(root, linked)).isDirectory() && !parse(linked).anchors.has(anchor)) report(file, `找不到錨點 ${target}`)
  }
}

const known = new Set(files)
function pair(english, chinese) {
  if (!known.has(english)) return report(chinese, `缺少英文版 ${english}`)
  if (!known.has(chinese)) return report(english, `缺少中文版 ${chinese}`)
  const link = (from, to) => relative(dirname(from), to)
  if (!parse(english).text.includes(`English | [繁體中文](${link(english, chinese)})`)) report(english, '開頭缺少中文版連結')
  if (!parse(chinese).text.includes(`[English](${link(chinese, english)}) | 繁體中文`)) report(chinese, '開頭缺少英文版連結')
  const shape = (file) => parse(file).headings.map(({ level }) => level).join('')
  if (shape(english) !== shape(chinese)) report(english, `標題結構與 ${chinese} 不同`)
}
const chinesePath = (file) => [file.replace('docs/en/', 'docs/'), file.replace('docs/en/', '')].find((path) => known.has(path)) ?? file.replace('docs/en/', 'docs/')
for (const file of files) {
  // 歷史文件保留原樣，只檢查連結。
  if (file.startsWith('docs/history/')) continue
  if (file.startsWith('docs/en/')) pair(file, chinesePath(file))
  else if (/(^|\/)README\.md$/.test(file)) pair(file, file.replace(/README\.md$/, 'README.zh-TW.md'))
  else if (/(^|\/)README\.zh-TW\.md$/.test(file) && !known.has(file.replace('.zh-TW', ''))) report(file, '缺少英文版 README.md')
  else {
    // 標示有英文版的中文文件，英文版不可遺失。
    const link = parse(file).text.match(/^\[English\]\(([^)]+)\) \| 繁體中文$/m)?.[1]
    if (link) pair(normalize(join(dirname(file), link)), file)
  }
}

if (problems.length) {
  console.error([...new Set(problems)].join('\n'))
  process.exit(1)
}
console.log(`文件檢查通過：${files.length} 份`)
