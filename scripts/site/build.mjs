#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = dirname(fileURLToPath(import.meta.url))
const repoRoot = resolve(scriptDir, '../..')

function parseOutDir(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--out' && argv[i + 1]) {
      return resolve(process.cwd(), argv[i + 1])
    }
    if (argv[i]?.startsWith('--out=')) {
      return resolve(process.cwd(), argv[i].slice('--out='.length))
    }
  }
  return resolve(repoRoot, '_site')
}

const outDir = parseOutDir(process.argv.slice(2))
const siteDir = resolve(repoRoot, 'site')
const webDir = resolve(repoRoot, 'apps/web')
const brandSrcDir = resolve(webDir, 'public/brand')
const demoBuildDir = resolve(webDir, 'dist-demo')
const demoOutDir = resolve(outDir, 'demo')

execFileSync(process.execPath, [resolve(webDir, 'scripts/dogstack-i18n-check.mjs'), resolve(siteDir, 'locales')], { stdio: 'inherit' })
execFileSync('npm', ['--prefix', webDir, 'run', 'build:demo'], {
  cwd: repoRoot,
  stdio: 'inherit',
  env: { ...process.env, VITE_DEMO_MODE: '1' },
})

rmSync(outDir, { recursive: true, force: true })
mkdirSync(outDir, { recursive: true })
cpSync(siteDir, outDir, { recursive: true })

cpSync(resolve(webDir, 'src/i18n/dogstack-i18n.js'), resolve(outDir, 'dogstack-i18n.js'))

const homepage = resolve(outDir, 'index.html')
const html = readFileSync(homepage, 'utf8')
writeFileSync(homepage, html.replace(/(href|src)="(\.\/[^"?]+\.(?:css|js))"/g, (_, attr, path) => {
  const bytes = readFileSync(resolve(outDir, path))
  const version = createHash('sha256').update(bytes).digest('hex').slice(0, 12)
  return `${attr}="${path}?v=${version}"`
}))

const outBrandDir = resolve(outDir, 'assets/brand')
mkdirSync(outBrandDir, { recursive: true })
for (const file of ['favicon.svg', 'mark.svg', 'login-art.webp']) {
  cpSync(resolve(brandSrcDir, file), resolve(outBrandDir, file))
}

cpSync(demoBuildDir, demoOutDir, { recursive: true })
const builtDemoHtml = resolve(demoOutDir, 'demo.html')
if (existsSync(builtDemoHtml)) {
  renameSync(builtDemoHtml, resolve(demoOutDir, 'index.html'))
}

rmSync(demoBuildDir, { recursive: true, force: true })
writeFileSync(resolve(outDir, '.nojekyll'), '')

const requiredFiles = [
  'index.html',
  'styles.css',
  'frame.css',
  'app.js',
  'dogstack-i18n.js',
  'locales/manifest.json',
  'assets/brand/favicon.svg',
  'assets/brand/mark.svg',
  'assets/brand/login-art.webp',
  'demo/index.html',
  'demo/theme.js',
  'demo/brand/favicon.svg',
  'demo/brand/mark.svg',
  'demo/brand/login-art.webp',
]
for (const rel of requiredFiles) {
  const target = resolve(outDir, rel)
  if (!existsSync(target)) {
    throw new Error(`Missing expected build artifact: ${target}`)
  }
}

execFileSync(process.execPath, ['--check', resolve(outDir, 'app.js')], { stdio: 'inherit' })
console.log(`Built Pointer site + live demo into ${outDir}`)
