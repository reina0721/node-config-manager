import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const consoleDir = path.resolve(scriptDir, '../..')
const repoRoot = path.resolve(consoleDir, '..')
const backendDir = path.join(repoRoot, 'backend')
const specPath = path.join(backendDir, '.cache', 'final-openapi.json')
const outPath = path.join(consoleDir, 'sdk', 'generated', 'openapi.d.ts')
const checkMode = process.argv.includes('--check')

if (!fs.existsSync(specPath)) {
  console.log('Exporting OpenAPI 3.1 contract from Rust backend via xtask...')
  execFileSync('cargo', ['run', '-p', 'xtask', '--', 'openapi-export'], {
    cwd: backendDir,
    stdio: 'inherit',
  })
}

const cliPath = path.join(consoleDir, 'node_modules', 'openapi-typescript', 'bin', 'cli.js')
const tempOut = `${outPath}.tmp`

fs.mkdirSync(path.dirname(outPath), { recursive: true })
execFileSync(process.execPath, [cliPath, specPath, '-o', tempOut], {
  cwd: consoleDir,
  stdio: 'inherit',
})

const header = '/* eslint-disable */\n// Auto-generated from backend/.cache/final-openapi.json (cargo run -p xtask -- openapi-export). Do not edit manually.\n'
const generated = header + fs.readFileSync(tempOut, 'utf8').replaceAll('\r\n', '\n')
fs.rmSync(tempOut, { force: true })

if (checkMode) {
  if (!fs.existsSync(outPath)) {
    console.error(`Missing generated OpenAPI contract: ${outPath}`)
    process.exit(1)
  }
  const current = fs.readFileSync(outPath, 'utf8').replaceAll('\r\n', '\n')
  if (current !== generated) {
    console.error('OpenAPI contract drift detected! Run `pnpm run sync:openapi` inside console/.')
    process.exit(1)
  }
  console.log('OpenAPI contract is synchronized with backend OpenAPI 3.1 specification.')
} else {
  fs.writeFileSync(outPath, generated, 'utf8')
  console.log(`Generated OpenAPI types at ${path.relative(consoleDir, outPath)} (${generated.length} bytes).`)
}
