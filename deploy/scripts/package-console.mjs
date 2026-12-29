import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(scriptDir, '../..')
const consoleDir = path.join(repoRoot, 'console')
const srcDir = path.join(consoleDir, '.output', 'public')
const outRoot = path.resolve(process.argv[2] || path.join(repoRoot, 'dist', 'admin-static'))
const outWebui = path.join(outRoot, 'webui')
const outManifest = path.join(outRoot, 'webui-manifest.json')

if (!fs.existsSync(srcDir)) {
  console.error(`Missing static build directory: ${srcDir}. Run \`pnpm run build\` inside console/ first.`)
  process.exit(1)
}

const pkg = JSON.parse(fs.readFileSync(path.join(consoleDir, 'package.json'), 'utf8'))
const version = String(pkg.version || '').trim()
if (!/^\d+\.\d+\.\d+$/.test(version)) {
  console.error(`Invalid console version in package.json: ${version}`)
  process.exit(1)
}

fs.rmSync(outWebui, { recursive: true, force: true })
fs.mkdirSync(outWebui, { recursive: true })

const files = {}

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    // Preserve nodectl AssetManifest safety invariant: never include dot-prefixed segments
    if (entry.name.startsWith('.')) continue
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      walk(full)
    } else if (entry.isFile()) {
      const rel = path.relative(srcDir, full).replaceAll('\\', '/')
      if (!/^[A-Za-z0-9/_!.-]+$/.test(rel)) {
        throw new Error(`Unsafe static asset path rejected: ${rel}`)
      }
      const bytes = fs.readFileSync(full)
      const dst = path.join(outWebui, rel)
      fs.mkdirSync(path.dirname(dst), { recursive: true })
      fs.writeFileSync(dst, bytes)
      files[rel] = crypto.createHash('sha256').update(bytes).digest('hex')
    }
  }
}

walk(srcDir)

// Guarantee both index.html and 200.html exist for Nginx `try_files $uri $uri/ /nc/200.html =404;`
if (!files['200.html'] && files['index.html']) {
  const bytes = fs.readFileSync(path.join(outWebui, 'index.html'))
  fs.writeFileSync(path.join(outWebui, '200.html'), bytes)
  files['200.html'] = files['index.html']
}
if (!files['index.html'] && files['200.html']) {
  const bytes = fs.readFileSync(path.join(outWebui, '200.html'))
  fs.writeFileSync(path.join(outWebui, 'index.html'), bytes)
  files['index.html'] = files['200.html']
}

const sortedFiles = Object.fromEntries(Object.keys(files).sort().map(k => [k, files[k]]))
const manifest = { version, files: sortedFiles }
fs.writeFileSync(outManifest, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')

console.log(
  `Packaged ${Object.keys(sortedFiles).length} pure-static console assets (v${version}) -> ${path.relative(repoRoot, outRoot)}`,
)
