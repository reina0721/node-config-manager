import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

process.exitCode = 0;
let emitted = false;

function emit(obj) {
  if (emitted) return;
  emitted = true;
  process.exitCode = 0;
  try {
    process.stdout.write(JSON.stringify(obj));
  } catch {
    process.stdout.write('{}');
  }
}

process.on('uncaughtException', () => emit({}));
process.on('unhandledRejection', () => emit({}));

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');

const BACKEND_PROD_RE =
  /^(?:backend\/(?:crates|tools)\/.+\.(?:rs|toml|tpl)|src\/.+\.rs)$/;
const CONSOLE_CODE_RE =
  /^console\/(?!.*\.(?:test|spec)\.(?:ts|tsx|js|mjs)$).+\.(?:ts|tsx|vue|css)$/;

const BACKEND_VERIFY_CMD_RE =
  /\b(?:cargo\s+(?:test|check|clippy|xtask)\b|cargo\s+run\b[^\n]*\bxtask\b|make\s+(?:-C\s+backend\s+)?(?:arch-check|schema-check|openapi-check|surface-check|doccheck|cold-check|linux-check|gate-auto|verify|test)\b)/;
const CONSOLE_VERIFY_CMD_RE =
  /\b(?:pnpm\s+(?:--dir\s+console\s+)?(?:run\s+)?(?:arch:check|typecheck|test:unit|test:arch|test:e2e|verify|build|sync:openapi:check)|vitest\s+run|nuxt\s+typecheck|playwright\s+test)\b/;

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function toNativePath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) return '';
  const trimmed = rawPath.trim();
  if (process.platform === 'win32') {
    const mnt = /^\/mnt\/([a-zA-Z])(?:\/(.*))?$/.exec(trimmed);
    if (mnt) {
      const rest = (mnt[2] ?? '').replaceAll('/', '\\');
      return `${mnt[1].toUpperCase()}:\\${rest}`;
    }
  } else {
    const winDrive = /^([a-zA-Z]):[\\/](.*)$/.exec(trimmed);
    if (winDrive) {
      const rest = winDrive[2].replaceAll('\\', '/');
      return `/mnt/${winDrive[1].toLowerCase()}/${rest}`;
    }
  }
  return trimmed;
}

function resolveRepoRoot(payload) {
  const candidates = [
    ...(Array.isArray(payload?.workspacePaths) ? payload.workspacePaths : []),
    payload?.cwd,
    DEFAULT_REPO_ROOT,
  ]
    .map(toNativePath)
    .filter(Boolean);

  for (const cand of candidates) {
    try {
      if (fs.existsSync(path.join(cand, '.agents'))) {
        return path.resolve(cand);
      }
    } catch {
      // Try next.
    }
  }
  return DEFAULT_REPO_ROOT;
}

function toRepoRelative(rawTarget, repoRoot, cwd) {
  const nativeRaw = toNativePath(rawTarget);
  if (!nativeRaw) return null;
  const abs = path.isAbsolute(nativeRaw)
    ? path.resolve(nativeRaw)
    : path.resolve(toNativePath(cwd) || repoRoot, nativeRaw);
  const rel = path.relative(repoRoot, abs).split(path.sep).join('/');
  if (rel === '..' || rel.startsWith('../') || path.isAbsolute(rel)) return null;
  return rel;
}

function extractStepInfo(obj) {
  if (!obj || typeof obj !== 'object') return null;
  const type = String(obj.type ?? obj.stepType ?? '');
  const tool = String(
    obj.tool ?? obj.toolName ?? obj.toolCall?.name ?? obj.generic?.toolName ?? ''
  );
  const rawArgs = obj.args ?? obj.toolArgs ?? obj.toolCall?.args ?? obj.generic?.args ?? null;
  let args = rawArgs;
  if (typeof rawArgs === 'string') {
    try {
      args = JSON.parse(rawArgs);
    } catch {
      args = null;
    }
  }
  return { type, tool, args: args && typeof args === 'object' ? args : null };
}

/**
 * Compute deterministic workspace fingerprint matching `xtask::gate_auto::compute_git_tree_sha`:
 * `HEAD:<sha>\n` + UTF-8 byte-sorted `FILE:<rel>:<sha256>\n` / `DELETED:<rel>\n` entries,
 * excluding `.agents/scratch/`. Returns `null` if `repoRoot` is not inside a Git working tree.
 */
function computeGitTreeSha(repoRoot) {
  try {
    const inside = execFileSync('git', ['rev-parse', '--is-inside-work-tree'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (inside !== 'true') return null;
  } catch {
    return null;
  }

  let head = 'UNBORN';
  try {
    const rawHead = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (rawHead) head = rawHead.toLowerCase();
  } catch {
    head = 'UNBORN';
  }

  const queries =
    head === 'UNBORN'
      ? [
          ['diff', '--name-only', '--cached', '-z'],
          ['ls-files', '--others', '--exclude-standard', '-z'],
        ]
      : [
          ['diff', '--name-only', '-z', 'HEAD'],
          ['ls-files', '--others', '--exclude-standard', '-z'],
        ];

  const dirtySet = new Set();
  for (const args of queries) {
    try {
      const buf = execFileSync('git', args, {
        cwd: repoRoot,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      let start = 0;
      for (let i = 0; i <= buf.length; i++) {
        if (i === buf.length || buf[i] === 0) {
          if (i > start) {
            const rel = buf
              .subarray(start, i)
              .toString('utf8')
              .replaceAll('\\', '/')
              .trim();
            if (rel && !rel.startsWith('.agents/scratch/')) {
              dirtySet.add(rel);
            }
          }
          start = i + 1;
        }
      }
    } catch {
      // Ignore partial git query error.
    }
  }

  const sortedPaths = [...dirtySet].sort((a, b) =>
    Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
  );

  const hasher = crypto.createHash('sha256');
  hasher.update(`HEAD:${head}\n`, 'utf8');
  for (const rel of sortedPaths) {
    const full = path.join(repoRoot, ...rel.split('/'));
    let isRegularFile = false;
    try {
      isRegularFile = fs.statSync(full).isFile();
    } catch {
      isRegularFile = false;
    }
    if (isRegularFile) {
      const bytes = fs.readFileSync(full);
      const fileSha = crypto.createHash('sha256').update(bytes).digest('hex');
      hasher.update(`FILE:${rel}:${fileSha}\n`, 'utf8');
    } else {
      hasher.update(`DELETED:${rel}\n`, 'utf8');
    }
  }
  return hasher.digest('hex');
}

function verifyBackendGateReceipt(repoRoot, backendDirtyAfterCmd) {
  const receiptPath = path.join(repoRoot, '.agents', 'scratch', 'last-gate-receipt.json');
  if (!fs.existsSync(receiptPath)) {
    return backendDirtyAfterCmd
      ? 'backend verification gate (cargo test / clippy / make -C backend gate-auto)'
      : null;
  }

  let receipt;
  try {
    receipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
  } catch {
    return 'backend gate receipt (.agents/scratch/last-gate-receipt.json is malformed JSON; re-run `make -C backend gate-auto`)';
  }

  if (!receipt || typeof receipt !== 'object' || receipt.exit_code !== 0) {
    const code = receipt?.exit_code ?? 'unknown';
    return `backend gate receipt failed (.agents/scratch/last-gate-receipt.json recorded exit_code=${code}; fix failures and re-run \`make -C backend gate-auto\`)`;
  }

  const currentSha = computeGitTreeSha(repoRoot);
  if (currentSha) {
    if (typeof receipt.git_tree_sha !== 'string' || receipt.git_tree_sha !== currentSha) {
      return 'backend gate receipt is stale (.agents/scratch/last-gate-receipt.json workspace fingerprint does not match modified files; re-run `make -C backend gate-auto`)';
    }
    return null;
  }

  return backendDirtyAfterCmd
    ? 'backend verification gate (cargo test / clippy / make -C backend gate-auto)'
    : null;
}

function inspectRecentTurn(transcriptFile, repoRoot, cwd) {
  if (!transcriptFile || !fs.existsSync(transcriptFile)) return null;
  const raw = fs.readFileSync(transcriptFile, 'utf8');
  const lines = raw.split(/\r?\n/).filter(Boolean);

  const parsed = [];
  for (const line of lines) {
    try {
      const item = extractStepInfo(JSON.parse(line));
      if (item) parsed.push(item);
    } catch {
      // Skip malformed line.
    }
  }
  if (parsed.length === 0) return null;

  let startIdx = 0;
  for (let i = parsed.length - 1; i >= 0; i--) {
    if (/USER_INPUT|USER_MESSAGE/i.test(parsed[i].type)) {
      startIdx = i + 1;
      break;
    }
  }

  let backendTouched = false;
  let backendDirty = false;
  let consoleDirty = false;

  for (let i = startIdx; i < parsed.length; i++) {
    const step = parsed[i];
    if ((step.tool === 'write_file' || step.tool === 'edit_file') && step.args) {
      const targetPath = step.args.Path ?? step.args.TargetFile ?? step.args.file_path ?? '';
      const rel = toRepoRelative(targetPath, repoRoot, cwd);
      if (!rel || rel.startsWith('.agents/scratch/')) continue;
      if (BACKEND_PROD_RE.test(rel)) {
        backendTouched = true;
        backendDirty = true;
      }
      if (CONSOLE_CODE_RE.test(rel)) consoleDirty = true;
    } else if (step.tool === 'run_command' && step.args) {
      const cmd = String(step.args.CommandLine ?? step.args.commandLine ?? step.args.command ?? '');
      if (BACKEND_VERIFY_CMD_RE.test(cmd)) backendDirty = false;
      if (CONSOLE_VERIFY_CMD_RE.test(cmd)) consoleDirty = false;
    }
  }

  const missing = [];
  if (backendTouched) {
    const backendIssue = verifyBackendGateReceipt(repoRoot, backendDirty);
    if (backendIssue) missing.push(backendIssue);
  }
  if (consoleDirty) {
    missing.push('console verification gate (pnpm --dir console run arch:check / typecheck / build)');
  }
  return missing;
}

async function main() {
  const raw = await readStdin();
  if (!raw.trim()) {
    emit({});
    return;
  }
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    emit({});
    return;
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    emit({});
    return;
  }
  if (
    payload.continuationActive === true ||
    payload.fullyIdle === false ||
    payload.terminationReason !== 'NO_TOOL_CALL' ||
    process.env.NODECTL_SKIP_STOP_GATE === '1'
  ) {
    emit({});
    return;
  }

  const repoRoot = resolveRepoRoot(payload);
  const transcriptPath = toNativePath(payload.transcriptPath);
  const missing = inspectRecentTurn(transcriptPath, repoRoot, payload.cwd);
  if (!missing || missing.length === 0) {
    emit({});
    return;
  }

  emit({
    decision: 'continue',
    reason:
      `[nodectl-stop-gate] Source files were modified without verified gate completion: ${missing.join('; ')}. ` +
      'Run the corresponding verification gate before concluding your turn.',
  });
}

try {
  await main();
} catch {
  emit({});
}
