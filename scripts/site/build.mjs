#!/usr/bin/env node
import { execFileSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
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

execFileSync('npm', ['--prefix', webDir, 'run', 'build:demo'], {
  cwd: repoRoot,
  stdio: 'inherit',
  env: { ...process.env, VITE_DEMO_MODE: '1' },
})

rmSync(outDir, { recursive: true, force: true })
mkdirSync(outDir, { recursive: true })
cpSync(siteDir, outDir, { recursive: true })

const outBrandDir = resolve(outDir, 'assets/brand')
mkdirSync(outBrandDir, { recursive: true })
for (const file of ['favicon.svg', 'mark.svg', 'login-art.png']) {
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
  'app.js',
  'assets/brand/favicon.svg',
  'assets/brand/mark.svg',
  'assets/brand/login-art.png',
  'demo/index.html',
  'demo/brand/favicon.svg',
  'demo/brand/mark.svg',
  'demo/brand/login-art.png',
]
for (const rel of requiredFiles) {
  const target = resolve(outDir, rel)
  if (!existsSync(target)) {
    throw new Error(`Missing expected build artifact: ${target}`)
  }
}

execFileSync(process.execPath, ['--check', resolve(outDir, 'app.js')], { stdio: 'inherit' })
console.log(`Built Pointer site + live demo into ${outDir}`)
