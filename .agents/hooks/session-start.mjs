import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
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

function isExistingDir(candidate) {
  if (typeof candidate !== 'string' || !candidate.trim()) return false;
  try {
    return fs.statSync(candidate).isDirectory();
  } catch {
    return false;
  }
}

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

function resolveWorkDir(payload) {
  const nativeCwd = toNativePath(payload?.cwd);
  if (isExistingDir(nativeCwd)) return path.resolve(nativeCwd);
  if (Array.isArray(payload?.workspacePaths)) {
    for (const p of payload.workspacePaths) {
      const nativeWs = toNativePath(p);
      if (isExistingDir(nativeWs)) return path.resolve(nativeWs);
    }
  }
  return DEFAULT_REPO_ROOT;
}

function readGitBranchSummary(workDir) {
  try {
    const out = execFileSync(
      'git',
      ['status', '--short', '--branch', '--untracked-files=normal'],
      {
        cwd: workDir,
        encoding: 'utf8',
        timeout: 1800,
        windowsHide: true,
        maxBuffer: 2 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      }
    );
    const lines = out.replaceAll('\r\n', '\n').split('\n').filter(Boolean);
    let branch = 'HEAD';
    let modified = 0;
    let untracked = 0;
    for (const line of lines) {
      if (line.startsWith('## ')) {
        branch = line.slice(3).trim() || 'HEAD';
      } else if (line.startsWith('?? ')) {
        untracked++;
      } else {
        modified++;
      }
    }
    const state = modified === 0 && untracked === 0 ? 'clean' : `dirty:${modified}M/${untracked}U`;
    return `${branch} (${state})`;
  } catch {
    return null;
  }
}

async function main() {
  const raw = await readStdin();
  let payload = {};
  if (raw.trim()) {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      emit({});
      return;
    }
    payload = parsed;
  }

  const workDir = resolveWorkDir(payload);
  const gitSummary = readGitBranchSummary(workDir);
  if (!gitSummary) {
    emit({});
    return;
  }

  const line = `[nodectl-session] branch=${gitSummary} | workspaces=backend,console,clients,deploy,dev-scaffold`;
  emit({
    injectSteps: [
      {
        systemMessage: {
          systemMessage: line,
        },
      },
    ],
  });
}

try {
  await main();
} catch {
  emit({});
}
