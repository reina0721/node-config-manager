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
  /\b(?:cargo\s+(?:test|check|clippy|xtask)\b|make\s+(?:-C\s+backend\s+)?(?:arch-check|schema-check|openapi-check|surface-check|doccheck|verify|test)\b)/;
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

  let backendDirty = false;
  let consoleDirty = false;

  for (let i = startIdx; i < parsed.length; i++) {
    const step = parsed[i];
    if ((step.tool === 'write_file' || step.tool === 'edit_file') && step.args) {
      const targetPath = step.args.Path ?? step.args.TargetFile ?? step.args.file_path ?? '';
      const rel = toRepoRelative(targetPath, repoRoot, cwd);
      if (!rel || rel.startsWith('.agents/scratch/')) continue;
      if (BACKEND_PROD_RE.test(rel)) backendDirty = true;
      if (CONSOLE_CODE_RE.test(rel)) consoleDirty = true;
    } else if (step.tool === 'run_command' && step.args) {
      const cmd = String(step.args.CommandLine ?? step.args.commandLine ?? step.args.command ?? '');
      if (BACKEND_VERIFY_CMD_RE.test(cmd)) backendDirty = false;
      if (CONSOLE_VERIFY_CMD_RE.test(cmd)) consoleDirty = false;
    }
  }

  const missing = [];
  if (backendDirty) missing.push('backend verification gate (cargo test / clippy / make -C backend arch-check)');
  if (consoleDirty) missing.push('console verification gate (pnpm --dir console run arch:check / typecheck / build)');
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
      `[nodectl-stop-gate] Source files were modified without subsequent verification: ${missing.join('; ')}. ` +
      'Run the corresponding verification gate before concluding your turn.',
  });
}

try {
  await main();
} catch {
  emit({});
}
