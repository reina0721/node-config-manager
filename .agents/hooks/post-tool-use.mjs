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

const SKILL_NAME_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const PRIVATE_ID_RE =
  /dash\.cloudflare\.com\/[a-f0-9]{32}|(?<![A-Za-z])[A-Za-z]:[\\/](?:Users|coder)[\\/]/i;
const CRITICAL_GUARD_TOKENS = [
  'limit_req',
  'Content-Security-Policy',
  'RollbackLedger',
  'WizardDefaults',
];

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

function resolveTarget(rawPath, payload) {
  const nativeRaw = toNativePath(rawPath);
  if (!nativeRaw) return null;

  let baseRoot = DEFAULT_REPO_ROOT;
  const candidateRoots = [
    ...(Array.isArray(payload?.workspacePaths) ? payload.workspacePaths : []),
    payload?.cwd,
    DEFAULT_REPO_ROOT,
  ]
    .map(toNativePath)
    .filter(Boolean);

  for (const cand of candidateRoots) {
    try {
      if (fs.existsSync(path.join(cand, '.agents'))) {
        baseRoot = path.resolve(cand);
        break;
      }
    } catch {
      // Try next candidate.
    }
  }

  const absInitial = path.isAbsolute(nativeRaw)
    ? path.resolve(nativeRaw)
    : path.resolve(toNativePath(payload?.cwd) || baseRoot, nativeRaw);

  const relPosix = path.relative(baseRoot, absInitial).split(path.sep).join('/');
  if (relPosix === '..' || relPosix.startsWith('../') || path.isAbsolute(relPosix)) {
    return null;
  }

  return { repoRoot: baseRoot, absPath: absInitial, relPosix };
}

function isGovernedAgentMarkdown(relPosix) {
  if (relPosix.startsWith('.agents/scratch/')) return false;
  return (
    relPosix === 'AGENTS.md' ||
    /^[^/]+\/AGENTS\.md$/.test(relPosix) ||
    /^\.agents\/skills\/.+\.md$/.test(relPosix) ||
    /^\.agents\/agents\/.+\.md$/.test(relPosix)
  );
}

function isConsoleProductSource(relPosix) {
  if (!/^console\/(?:domains|platform|app)\//.test(relPosix)) return false;
  if (/\.(?:test|spec)\.(?:ts|tsx)$/.test(relPosix)) return false;
  return /\.(?:ts|tsx|vue|json)$/.test(relPosix);
}

function isShrinkageGuardedSource(relPosix) {
  if (/^backend\/crates\/.+\.rs$/.test(relPosix)) return true;
  if (/^console\/(?:domains|platform)\/.+\.(?:ts|vue)$/.test(relPosix)) {
    return !/\.(?:test|spec)\.ts$/.test(relPosix);
  }
  return false;
}

function splitCleanLines(text) {
  const normalized = String(text ?? '').replaceAll('\r\n', '\n');
  const trimmedEnd = normalized.endsWith('\n') ? normalized.slice(0, -1) : normalized;
  if (!trimmedEnd) return [];
  return trimmedEnd.split('\n');
}

function countProductionLines(text) {
  const lines = splitCleanLines(text);
  let prod = 0;
  for (const line of lines) {
    const t = line.trim();
    if (!t || t.startsWith('//')) continue;
    prod += 1;
  }
  return { totalLines: lines.length, prodLines: prod };
}

function countTokenOccurrences(text, token) {
  if (!text || !token) return 0;
  let count = 0;
  let idx = 0;
  while ((idx = text.indexOf(token, idx)) !== -1) {
    count += 1;
    idx += token.length;
  }
  return count;
}

function checkEditShrinkage(relPosix, toolName, args) {
  if (toolName !== 'edit_file' || !args || !isShrinkageGuardedSource(relPosix)) {
    return [];
  }

  const hunks = [];
  if (Array.isArray(args.Edits)) {
    for (const edit of args.Edits) {
      if (edit && typeof edit.Target === 'string' && typeof edit.Replacement === 'string') {
        hunks.push({ target: edit.Target, replacement: edit.Replacement });
      }
    }
  } else if (typeof args.Target === 'string' && typeof args.Replacement === 'string') {
    hunks.push({ target: args.Target, replacement: args.Replacement });
  }
  if (hunks.length === 0) return [];

  const alerts = [];
  for (let i = 0; i < hunks.length; i++) {
    const { target, replacement } = hunks[i];
    const tgtStats = countProductionLines(target);
    const repStats = countProductionLines(replacement);

    if (tgtStats.totalLines >= 20 && tgtStats.prodLines > 0) {
      const shrinkRatio = (tgtStats.prodLines - repStats.prodLines) / tgtStats.prodLines;
      if (shrinkRatio > 0.3) {
        const pct = Math.round(shrinkRatio * 100);
        alerts.push({
          code: 'diff-shrinkage-alert',
          message: `Hunk #${i + 1} shrank production line count by ${pct}% (${tgtStats.prodLines} -> ${repStats.prodLines} lines); verify no domain behavior, error branch, or security invariant was silently dropped`,
        });
      }
    }

    const removedGuards = CRITICAL_GUARD_TOKENS.filter(
      tok => countTokenOccurrences(target, tok) > countTokenOccurrences(replacement, tok)
    );
    if (removedGuards.length > 0) {
      alerts.push({
        code: 'diff-shrinkage-alert',
        message: `Hunk #${i + 1} removed critical guard token(s): ${removedGuards.join(', ')}; confirm parity and negative-control test coverage`,
      });
    }
  }

  return alerts;
}

function checkConsoleAntiSlop(relPosix, content) {
  const issues = [];
  const base = path.posix.basename(relPosix);
  if (/^(?:seed|mock|demo|fake)-[a-z0-9-]+\.(?:ts|vue)$/i.test(base)) {
    issues.push({
      line: 1,
      code: 'forbidden-seed-file',
      message: 'Production seed/mock/demo file is forbidden; wire real OpenAPI queries via ~/sdk',
    });
  }
  const stripped = content.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  if (/from\s+['"][^'"]*\/(?:seed|mock|demo|fake)-[^'"]+['"]/i.test(stripped)) {
    issues.push({
      line: 1,
      code: 'forbidden-seed-import',
      message: 'Importing seed/mock/demo data into production console code is forbidden',
    });
  }
  const isUiOrLocale =
    relPosix.endsWith('.vue') || relPosix.includes('/locales/');
  if (isUiOrLocale && /\/(?:nc|admin)\/api\/[a-z0-9/_-]+/i.test(stripped)) {
    issues.push({
      line: 1,
      code: 'raw-api-path-in-ui',
      message: 'Raw /nc/api/* or /admin/api/* path string leaked into UI template or locale JSON',
    });
  }
  return issues;
}

function checkFrontmatter(relPosix, lines) {
  const issues = [];
  const skillMatch = /^\.agents\/skills\/([^/]+)\/SKILL\.md$/.exec(relPosix);
  const startsWithFence = lines[0]?.trim() === '---';

  if (!skillMatch && !startsWithFence) {
    return { issues, bodyStartLineIdx: 0 };
  }

  if (!startsWithFence) {
    issues.push({
      line: 1,
      code: 'frontmatter-missing',
      message: 'SKILL.md must begin with YAML frontmatter delimited by "---" on line 1',
    });
    return { issues, bodyStartLineIdx: 0 };
  }

  let closeIdx = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i].trim() === '---') {
      closeIdx = i;
      break;
    }
  }
  if (closeIdx === -1) {
    issues.push({
      line: 1,
      code: 'frontmatter-unclosed',
      message: 'YAML frontmatter starting at line 1 is missing its closing "---"',
    });
    return { issues, bodyStartLineIdx: lines.length };
  }

  const fields = new Map();
  let currentKey = null;
  for (let i = 1; i < closeIdx; i++) {
    const rawLine = lines[i];
    const lineNo = i + 1;
    if (/^\s*\t/.test(rawLine)) {
      issues.push({
        line: lineNo,
        code: 'yaml-tab-indent',
        message: 'YAML frontmatter forbids tab indentation; use spaces',
      });
    }
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (/^[ ]+/.test(rawLine)) {
      if (currentKey) fields.get(currentKey).parts.push(trimmed);
      continue;
    }
    const kv = /^([A-Za-z0-9_-]+)\s*:(?:\s*(.*))?$/.exec(rawLine);
    if (!kv) {
      issues.push({
        line: lineNo,
        code: 'yaml-invalid-line',
        message: `Malformed YAML frontmatter line "${trimmed}"`,
      });
      currentKey = null;
      continue;
    }
    currentKey = kv[1];
    const rest = (kv[2] ?? '').trim();
    const parts = rest && !/^[>|][+-]?$/.test(rest) ? [rest] : [];
    fields.set(currentKey, { line: lineNo, parts });
  }

  if (skillMatch) {
    const expectedDir = skillMatch[1];
    const nameEntry = fields.get('name');
    const nameVal = nameEntry ? nameEntry.parts.join(' ').trim() : '';
    if (!nameVal) {
      issues.push({
        line: nameEntry?.line ?? 1,
        code: 'frontmatter-name-missing',
        message: 'SKILL.md frontmatter requires a non-empty "name" field',
      });
    } else if (!SKILL_NAME_RE.test(nameVal)) {
      issues.push({
        line: nameEntry.line,
        code: 'frontmatter-name-format',
        message: `Skill name "${nameVal}" must be lowercase kebab-case`,
      });
    } else if (nameVal !== expectedDir) {
      issues.push({
        line: nameEntry.line,
        code: 'skill-name-mismatch',
        message: `Skill frontmatter name "${nameVal}" does not match folder "${expectedDir}"`,
      });
    }

    const descEntry = fields.get('description');
    const descVal = descEntry ? descEntry.parts.join(' ').trim() : '';
    if (!descVal || descVal.length < 20) {
      issues.push({
        line: descEntry?.line ?? 1,
        code: 'frontmatter-description-short',
        message: 'SKILL.md frontmatter requires a "description" of at least 20 characters',
      });
    }
  }

  return { issues, bodyStartLineIdx: closeIdx + 1 };
}

function maskCodePreservingLines(lines, startIdx) {
  const masked = lines.map((line, idx) => (idx < startIdx ? '' : line));
  let fence = null;
  for (let i = startIdx; i < masked.length; i++) {
    const line = masked[i];
    const m = /^ {0,3}(`{3,}|~{3,})/.exec(line);
    if (!fence) {
      if (m) {
        fence = m[1];
        masked[i] = '';
      } else {
        masked[i] = line.replace(/(`+)([\s\S]*?)\1/g, s => ' '.repeat(s.length));
      }
    } else {
      if (m && m[1][0] === fence[0] && m[1].length >= fence.length && line.trim() === m[1]) {
        fence = null;
      }
      masked[i] = '';
    }
  }
  return masked;
}

function verifyExactPathOnDisk(repoRoot, targetAbs, dirCache) {
  const rel = path.relative(repoRoot, targetAbs);
  if (rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
    return 'outside-repository';
  }
  let cur = repoRoot;
  for (const part of rel.split(path.sep).filter(Boolean)) {
    if (!dirCache.has(cur)) {
      try {
        if (!fs.statSync(cur).isDirectory()) return 'missing-target';
        dirCache.set(cur, fs.readdirSync(cur));
      } catch {
        return 'missing-target';
      }
    }
    const entries = dirCache.get(cur);
    if (!entries.includes(part)) {
      return entries.some(e => e.toLowerCase() === part.toLowerCase())
        ? 'path-case-mismatch'
        : 'missing-target';
    }
    cur = path.join(cur, part);
  }
  return null;
}

function checkRelativeLinks(repoRoot, absFilePath, maskedLines) {
  const issues = [];
  const dirCache = new Map();
  const fileDir = path.dirname(absFilePath);
  const mdLinkRe =
    /!?\[(?:[^\[\]\\]|\\.|\[[^\]]*\])*\]\(\s*(?:<([^>\n]+)>|([^\s)\n]+))(?:\s+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*\)/g;

  for (let i = 0; i < maskedLines.length; i++) {
    const line = maskedLines[i];
    if (!line) continue;
    const lineNo = i + 1;
    for (const m of line.matchAll(mdLinkRe)) {
      const target = m[1] ?? m[2];
      if (!target || target.startsWith('#') || /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target)) {
        continue;
      }
      const cut = [target.indexOf('#'), target.indexOf('?'), target.length]
        .filter(v => v >= 0)
        .reduce((a, b) => Math.min(a, b));
      let localPart;
      try {
        localPart = decodeURIComponent(target.slice(0, cut));
      } catch {
        issues.push({ line: lineNo, code: 'invalid-link-encoding', message: `Malformed link "${target}"` });
        continue;
      }
      if (!localPart || /[<>{}$*]/.test(localPart)) continue;
      const resolved = localPart.startsWith('/')
        ? path.resolve(repoRoot, '.' + localPart)
        : path.resolve(fileDir, localPart);
      const status = verifyExactPathOnDisk(repoRoot, resolved, dirCache);
      if (status === 'missing-target') {
        issues.push({
          line: lineNo,
          code: 'broken-relative-link',
          message: `Broken relative link "${target}"`,
        });
      } else if (status === 'path-case-mismatch') {
        issues.push({
          line: lineNo,
          code: 'link-case-mismatch',
          message: `Filename case mismatch in link "${target}" (breaks on Linux)`,
        });
      }
    }
  }
  return issues;
}

function checkPrivateIdentifiers(maskedLines) {
  const issues = [];
  for (let i = 0; i < maskedLines.length; i++) {
    if (maskedLines[i] && PRIVATE_ID_RE.test(maskedLines[i])) {
      issues.push({
        line: i + 1,
        code: 'private-identifier-leak',
        message: 'Detected private host path or Cloudflare account/zone identifier in markdown',
      });
    }
  }
  return issues;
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
  if (typeof payload.error === 'string' && payload.error.trim().length > 0) {
    emit({});
    return;
  }

  const toolName = String(payload?.toolCall?.name ?? payload?.tool ?? payload?.toolName ?? '');
  const args = payload?.toolCall?.args;
  const rawPath = args?.Path ?? args?.TargetFile ?? args?.file_path ?? '';
  const target = resolveTarget(rawPath, payload);
  if (!target) {
    emit({});
    return;
  }

  const isAgentMd = isGovernedAgentMarkdown(target.relPosix);
  const isConsoleSrc = isConsoleProductSource(target.relPosix);
  const isShrinkageSrc = isShrinkageGuardedSource(target.relPosix);
  if (!isAgentMd && !isConsoleSrc && !isShrinkageSrc) {
    emit({});
    return;
  }

  const warningBlocks = [];

  if (isShrinkageSrc) {
    const shrinkageAlerts = checkEditShrinkage(target.relPosix, toolName, args);
    if (shrinkageAlerts.length > 0) {
      const details = shrinkageAlerts
        .map(a => `- ${target.relPosix} [${a.code}] ${a.message}`)
        .join('\n');
      warningBlocks.push(
        `[PostToolUse semantic-shrinkage-warning] Found ${shrinkageAlerts.length} alert(s) in ${target.relPosix}:\n${details}`
      );
    }
  }

  let content = null;
  if (fs.existsSync(target.absPath)) {
    try {
      content = fs.readFileSync(target.absPath, 'utf8');
    } catch {
      content = null;
    }
  } else if (typeof args?.Content === 'string') {
    content = args.Content;
  }

  if (isConsoleSrc && typeof content === 'string') {
    const slopIssues = checkConsoleAntiSlop(target.relPosix, content);
    if (slopIssues.length > 0) {
      const details = slopIssues
        .map(issue => `- ${target.relPosix}:${issue.line} [${issue.code}] ${issue.message}`)
        .join('\n');
      warningBlocks.push(
        `[PostToolUse anti-slop-guard] Found ${slopIssues.length} issue(s) in ${target.relPosix}:\n${details}`
      );
    }
  }

  if (isAgentMd && typeof content === 'string') {
    const lines = content.replaceAll('\r\n', '\n').split('\n');
    const { issues: fmIssues, bodyStartLineIdx } = checkFrontmatter(target.relPosix, lines);
    const maskedLines = maskCodePreservingLines(lines, bodyStartLineIdx);
    const linkIssues = checkRelativeLinks(target.repoRoot, target.absPath, maskedLines);
    const privIssues = checkPrivateIdentifiers(maskedLines);
    const allIssues = [...fmIssues, ...linkIssues, ...privIssues].sort((a, b) => a.line - b.line);
    if (allIssues.length > 0) {
      const details = allIssues
        .map(issue => `- ${target.relPosix}:${issue.line} [${issue.code}] ${issue.message}`)
        .join('\n');
      warningBlocks.push(
        `[PostToolUse agent-doc-check] Found ${allIssues.length} issue(s) in ${target.relPosix}:\n${details}`
      );
    }
  }

  if (warningBlocks.length === 0) {
    emit({});
    return;
  }

  const priorResult =
    typeof payload.result === 'string' && payload.result.trim().length > 0
      ? `${payload.result.trimEnd()}\n\n`
      : '';
  emit({
    overwriteResult: `${priorResult}${warningBlocks.join('\n\n')}`,
  });
}

try {
  await main();
} catch {
  emit({});
}
