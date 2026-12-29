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
    process.stdout.write(
      '{"decision":"deny","reason":"PreToolUse guardrail failed to serialize hook output; denying fail-open execution."}'
    );
  }
}

function denyFailSafe(detail) {
  emit({
    decision: 'deny',
    reason: `PreToolUse guardrail caught ${detail}; refusing fail-open execution.`,
  });
}

process.on('uncaughtException', () => denyFailSafe('an uncaught internal exception'));
process.on('unhandledRejection', () => denyFailSafe('an unhandled promise rejection'));

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_REPO_ROOT = path.resolve(SCRIPT_DIR, '../..');

const CONTAINER_OR_LINUX_LAUNCHERS = new Set(['wsl', 'docker', 'docker-compose', 'podman']);
const LINUX_ONLY_SCRIPTS_RE =
  /(?:^|[\\/"'])(?:install\.sh|deploy[\\/]scripts[\\/](?:release-package|build-proxy-adapter|test-integration|test-admin|test-installer|test-udp-quic)\.sh|scripts[\\/](?:release-package|build-proxy-adapter|test-integration|test-admin|test-installer|test-udp-quic)\.sh)\b/i;
const STRICT_WSL_BINS = new Set(['pnpm', 'npm', 'yarn', 'make', 'cargo']);

async function readStdin() {
  if (process.stdin.isTTY) return '';
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function toWslPath(winOrPosixPath) {
  const raw = typeof winOrPosixPath === 'string' && winOrPosixPath.trim()
    ? winOrPosixPath.trim()
    : DEFAULT_REPO_ROOT;
  const normalized = raw.replaceAll('\\', '/');
  const driveMatch = /^([a-zA-Z]):(?:\/(.*))?$/.exec(normalized);
  if (driveMatch) {
    const drive = driveMatch[1].toLowerCase();
    const rest = (driveMatch[2] ?? '').replace(/\/+$/, '');
    return rest ? `/mnt/${drive}/${rest}` : `/mnt/${drive}`;
  }
  return normalized;
}

function stripOuterQuotes(s) {
  if (s.length >= 2) {
    if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
      return s.slice(1, -1);
    }
  }
  return s;
}

function normalizeExeBase(token) {
  if (!token) return '';
  const base = path.win32.basename(stripOuterQuotes(token)).toLowerCase();
  return base.replace(/\.(?:exe|cmd|bat|ps1|com)$/i, '');
}

function findHostViolation(commandLine, strictWsl) {
  if (typeof commandLine !== 'string' || !commandLine.trim()) return null;
  const statements = commandLine
    .split(/(?:;|\r?\n|\|\||&&|\|)/)
    .map(s => s.trim())
    .filter(Boolean);

  for (const stmt of statements) {
    const tokens = stmt.split(/\s+/).filter(Boolean);
    let idx = 0;
    while (idx < tokens.length && (tokens[idx] === '&' || tokens[idx] === '.' || /^\$?env:|^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[idx]))) {
      idx++;
    }
    if (idx >= tokens.length) continue;

    const headBase = normalizeExeBase(tokens[idx]);
    if (CONTAINER_OR_LINUX_LAUNCHERS.has(headBase)) {
      continue;
    }

    // Always block direct execution of Linux/systemd release/install/integration scripts on Windows host.
    if ((headBase === 'sh' || headBase === 'bash') && LINUX_ONLY_SCRIPTS_RE.test(stmt)) {
      return {
        label: stmt,
        reason: 'Linux systemd/release scripts must execute inside WSL or Docker rather than Windows host bash.',
      };
    }

    // Block direct systemctl invocation on Windows host.
    if (headBase === 'systemctl') {
      return {
        label: 'systemctl',
        reason: 'systemd operations must run inside an isolated Linux/Docker container.',
      };
    }

    // When strict Linux/WSL toolchain mode is enabled (NODECTL_ENFORCE_WSL_TOOLCHAIN=1),
    // guard cargo/pnpm/make to execute inside Linux/WSL or Docker.
    if (strictWsl && STRICT_WSL_BINS.has(headBase)) {
      return {
        label: headBase,
        reason: 'NODECTL_ENFORCE_WSL_TOOLCHAIN=1 requires running cargo/pnpm/make inside WSL or Docker.',
      };
    }
  }
  return null;
}

async function main() {
  const raw = await readStdin();
  if (!raw.trim()) {
    denyFailSafe('an empty stdin payload');
    return;
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    denyFailSafe('malformed JSON on stdin');
    return;
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    denyFailSafe('a non-object stdin payload');
    return;
  }

  const forcedPlatform = process.env.NODECTL_HOOK_PLATFORM;
  const isWindowsHost = forcedPlatform
    ? forcedPlatform === 'win32'
    : process.platform === 'win32' &&
      !process.env.WSL_DISTRO_NAME &&
      !process.env.WSL_INTEROP &&
      !(typeof payload.cwd === 'string' && payload.cwd.startsWith('/'));

  if (!isWindowsHost) {
    emit({});
    return;
  }

  const toolCall = payload.toolCall;
  if (!toolCall || typeof toolCall !== 'object' || Array.isArray(toolCall)) {
    denyFailSafe('a missing or invalid toolCall descriptor');
    return;
  }

  const toolName = typeof toolCall.name === 'string' ? toolCall.name : '';
  if (toolName && toolName !== 'run_command') {
    emit({});
    return;
  }

  const args = toolCall.args;
  const cmdLine = args?.CommandLine ?? args?.commandLine ?? args?.command;
  if (typeof cmdLine !== 'string') {
    denyFailSafe('a missing string CommandLine argument on run_command');
    return;
  }

  const strictWsl = process.env.NODECTL_ENFORCE_WSL_TOOLCHAIN === '1';
  const violation = findHostViolation(cmdLine, strictWsl);
  if (!violation) {
    emit({});
    return;
  }

  const cwd =
    (typeof payload.cwd === 'string' && payload.cwd.trim()) ||
    (Array.isArray(payload.workspacePaths) && payload.workspacePaths[0]) ||
    DEFAULT_REPO_ROOT;
  const wslCwd = toWslPath(cwd);

  emit({
    decision: 'deny',
    reason:
      `Blocked Windows host execution of \`${violation.label}\`: ${violation.reason} ` +
      `Run inside Linux/WSL instead, e.g.: wsl -- bash -lc "cd '${wslCwd}' && ${violation.label.replaceAll('"', '\\"')}"`,
  });
}

try {
  await main();
} catch {
  denyFailSafe('an unexpected runtime error');
}
