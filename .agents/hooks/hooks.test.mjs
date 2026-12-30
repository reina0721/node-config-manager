import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const HOOKS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HOOKS_DIR, '../..');

function runHook(scriptName, payload, extraEnv = {}) {
  const out = execFileSync(process.execPath, [path.join(HOOKS_DIR, scriptName)], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    env: { ...process.env, ...extraEnv },
  });
  return JSON.parse(out);
}

function computeTestGitTreeSha(repoRoot) {
  const head = execFileSync('git', ['rev-parse', 'HEAD'], {
    cwd: repoRoot,
    encoding: 'utf8',
  })
    .trim()
    .toLowerCase();

  const dirtySet = new Set();
  for (const args of [
    ['diff', '--name-only', '-z', 'HEAD'],
    ['ls-files', '--others', '--exclude-standard', '-z'],
  ]) {
    const buf = execFileSync('git', args, { cwd: repoRoot });
    let start = 0;
    for (let i = 0; i <= buf.length; i++) {
      if (i === buf.length || buf[i] === 0) {
        if (i > start) {
          const rel = buf.subarray(start, i).toString('utf8').replaceAll('\\', '/').trim();
          if (rel && !rel.startsWith('.agents/scratch/')) dirtySet.add(rel);
        }
        start = i + 1;
      }
    }
  }

  const sorted = [...dirtySet].sort((a, b) =>
    Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))
  );
  const hasher = crypto.createHash('sha256');
  hasher.update(`HEAD:${head}\n`, 'utf8');
  for (const rel of sorted) {
    const full = path.join(repoRoot, ...rel.split('/'));
    if (fs.existsSync(full) && fs.statSync(full).isFile()) {
      const fileSha = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
      hasher.update(`FILE:${rel}:${fileSha}\n`, 'utf8');
    } else {
      hasher.update(`DELETED:${rel}\n`, 'utf8');
    }
  }
  return hasher.digest('hex');
}

test('session-start injects branch summary', () => {
  const res = runHook('session-start.mjs', { cwd: REPO_ROOT });
  assert.ok(Array.isArray(res.injectSteps));
  assert.match(res.injectSteps[0].systemMessage.systemMessage, /\[nodectl-session\] branch=/);
});

test('pre-tool-use denies Linux release/install script directly on Windows host and allows WSL wrapper', () => {
  const denied = runHook(
    'pre-tool-use.mjs',
    {
      cwd: REPO_ROOT,
      toolCall: { name: 'run_command', args: { CommandLine: 'bash deploy/scripts/release-package.sh' } },
    },
    { NODECTL_HOOK_PLATFORM: 'win32' }
  );
  assert.equal(denied.decision, 'deny');

  const allowed = runHook(
    'pre-tool-use.mjs',
    {
      cwd: REPO_ROOT,
      toolCall: { name: 'run_command', args: { CommandLine: 'wsl -- bash -lc "bash deploy/scripts/release-package.sh"' } },
    },
    { NODECTL_HOOK_PLATFORM: 'win32' }
  );
  assert.deepEqual(allowed, {});
});

test('post-tool-use catches broken skill frontmatter and console raw api path slop', () => {
  const badSkill = runHook('post-tool-use.mjs', {
    cwd: REPO_ROOT,
    toolCall: {
      name: 'write_file',
      args: {
        Path: path.join(REPO_ROOT, '.agents', 'skills', 'fake-bad-skill', 'SKILL.md'),
        Content: '---\nname: wrong-name\ndescription: short\n---\n# Bad\n',
      },
    },
    result: 'ok',
  });
  assert.match(badSkill.overwriteResult, /skill-name-mismatch/);
  assert.match(badSkill.overwriteResult, /frontmatter-description-short/);

  const badConsole = runHook('post-tool-use.mjs', {
    cwd: REPO_ROOT,
    toolCall: {
      name: 'write_file',
      args: {
        Path: path.join(REPO_ROOT, 'console', 'domains', 'overview', 'pages', '_synthetic_hook_probe.vue'),
        Content: '<template><p>Calling /nc/api/overview</p></template>\n',
      },
    },
    result: 'ok',
  });
  assert.match(badConsole.overwriteResult, /raw-api-path-in-ui/);
});

test('post-tool-use warns on >30% edit_file shrinkage, warns on critical guard token removal, and allows normal edits', () => {
  const target24Lines = Array.from(
    { length: 24 },
    (_, idx) => `    let step_${idx} = validate_step(${idx})?;`
  ).join('\n');
  const shrunkReplacement = Array.from(
    { length: 10 },
    (_, idx) => `    let step_${idx} = validate_step(${idx})?;`
  ).join('\n');

  const shrinkRes = runHook('post-tool-use.mjs', {
    cwd: REPO_ROOT,
    toolCall: {
      name: 'edit_file',
      args: {
        Path: path.join(REPO_ROOT, 'backend', 'crates', 'domains', 'nodectl-dom-deploy', 'src', 'lib.rs'),
        Target: target24Lines,
        Replacement: shrunkReplacement,
      },
    },
    result: 'Edited file',
  });
  assert.match(shrinkRes.overwriteResult, /\[PostToolUse semantic-shrinkage-warning\]/);
  assert.match(shrinkRes.overwriteResult, /diff-shrinkage-alert/);

  // Critical guard token removal (<20 lines must STILL trigger!)
  const guardRemovalRes = runHook('post-tool-use.mjs', {
    cwd: REPO_ROOT,
    toolCall: {
      name: 'edit_file',
      args: {
        Path: path.join(
          REPO_ROOT,
          'backend',
          'crates',
          'domains',
          'nodectl-dom-web-services',
          'src',
          'lib.rs'
        ),
        Target:
          'limit_req zone=website_auth burst=5 nodelay;\nadd_header Content-Security-Policy "default-src \'none\'" always;',
        Replacement: 'proxy_pass http://127.0.0.1:5244;',
      },
    },
    result: 'Edited file',
  });
  assert.match(guardRemovalRes.overwriteResult, /\[PostToolUse semantic-shrinkage-warning\]/);
  assert.match(guardRemovalRes.overwriteResult, /limit_req/);
  assert.match(guardRemovalRes.overwriteResult, /Content-Security-Policy/);

  // Console platform/domains critical guard token removal (WizardDefaults / RollbackLedger)
  const consoleGuardRes = runHook('post-tool-use.mjs', {
    cwd: REPO_ROOT,
    toolCall: {
      name: 'edit_file',
      args: {
        Path: path.join(REPO_ROOT, 'console', 'domains', 'config', 'composables', 'useSetup.ts'),
        Target: 'export function applyPreset(defaults: WizardDefaults) { return defaults; }',
        Replacement: 'export function applyPreset() { return {}; }',
      },
    },
    result: 'Edited file',
  });
  assert.match(consoleGuardRes.overwriteResult, /\[PostToolUse semantic-shrinkage-warning\]/);
  assert.match(consoleGuardRes.overwriteResult, /WizardDefaults/);

  // Normal edit (<30% shrinkage and preserves guard tokens) passes silently
  const normalReplacement = Array.from(
    { length: 21 },
    (_, idx) => `    let step_${idx} = validate_step(${idx})?;`
  ).join('\n');
  const normalRes = runHook('post-tool-use.mjs', {
    cwd: REPO_ROOT,
    toolCall: {
      name: 'edit_file',
      args: {
        Path: path.join(REPO_ROOT, 'backend', 'crates', 'domains', 'nodectl-dom-deploy', 'src', 'lib.rs'),
        Target: target24Lines,
        Replacement: normalReplacement,
      },
    },
    result: 'Edited file',
  });
  assert.deepEqual(normalRes, {});
});

test('stop gate falls back gracefully when no receipt exists and enforces console verification', () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'nodectl-stop-fallback-'));
  const transcript = path.join(tmpRepo, 'transcript.jsonl');
  try {
    fs.mkdirSync(path.join(tmpRepo, '.agents'), { recursive: true });
    const backendFile = path.join(
      tmpRepo,
      'backend',
      'crates',
      'kernel',
      'nodectl-kernel',
      'src',
      'lib.rs'
    );
    const consoleFile = path.join(tmpRepo, 'console', 'domains', 'overview', 'View.vue');

    fs.writeFileSync(
      transcript,
      [
        JSON.stringify({ type: 'USER_MESSAGE' }),
        JSON.stringify({ type: 'TOOL_CALL', tool: 'edit_file', args: { Path: backendFile } }),
        JSON.stringify({ type: 'TOOL_CALL', tool: 'edit_file', args: { Path: consoleFile } }),
      ].join('\n')
    );

    const blocked = runHook('stop.mjs', {
      cwd: tmpRepo,
      transcriptPath: transcript,
      terminationReason: 'NO_TOOL_CALL',
      continuationActive: false,
      fullyIdle: true,
    });
    assert.equal(blocked.decision, 'continue');
    assert.match(blocked.reason, /backend verification gate/);
    assert.match(blocked.reason, /console verification gate/);

    fs.appendFileSync(
      transcript,
      '\n' +
        [
          JSON.stringify({
            type: 'TOOL_CALL',
            tool: 'run_command',
            args: { CommandLine: 'cargo test --manifest-path backend/Cargo.toml --workspace' },
          }),
          JSON.stringify({
            type: 'TOOL_CALL',
            tool: 'run_command',
            args: { CommandLine: 'pnpm --dir console run typecheck' },
          }),
        ].join('\n')
    );
    const passed = runHook('stop.mjs', {
      cwd: tmpRepo,
      transcriptPath: transcript,
      terminationReason: 'NO_TOOL_CALL',
      continuationActive: false,
      fullyIdle: true,
    });
    assert.deepEqual(passed, {});
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});

test('stop gate blocks failed receipt, blocks stale post-edit receipt, and passes valid matching receipt', () => {
  const tmpRepo = fs.mkdtempSync(path.join(os.tmpdir(), 'nodectl-stop-receipt-'));
  const transcript = path.join(tmpRepo, 'transcript.jsonl');
  try {
    execFileSync('git', ['init'], { cwd: tmpRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.email', 'ci@example.com'], { cwd: tmpRepo, stdio: 'ignore' });
    execFileSync('git', ['config', 'user.name', 'CI'], { cwd: tmpRepo, stdio: 'ignore' });

    const scratchDir = path.join(tmpRepo, '.agents', 'scratch');
    fs.mkdirSync(scratchDir, { recursive: true });
    fs.writeFileSync(path.join(scratchDir, '.gitignore'), '*\n');

    const backendFile = path.join(
      tmpRepo,
      'backend',
      'crates',
      'domains',
      'nodectl-dom-share',
      'src',
      'lib.rs'
    );
    fs.mkdirSync(path.dirname(backendFile), { recursive: true });
    fs.writeFileSync(backendFile, 'pub fn share() -> u32 { 1 }\n');
    execFileSync('git', ['add', '.'], { cwd: tmpRepo, stdio: 'ignore' });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: tmpRepo, stdio: 'ignore' });

    // Edit backend file and run gate-auto in transcript
    fs.writeFileSync(backendFile, 'pub fn share() -> u32 { 2 }\n');
    fs.writeFileSync(
      transcript,
      [
        JSON.stringify({ type: 'USER_MESSAGE' }),
        JSON.stringify({ type: 'TOOL_CALL', tool: 'edit_file', args: { Path: backendFile } }),
        JSON.stringify({
          type: 'TOOL_CALL',
          tool: 'run_command',
          args: { CommandLine: 'make -C backend gate-auto' },
        }),
      ].join('\n')
    );

    const shaAfterFirstEdit = computeTestGitTreeSha(tmpRepo);
    const receiptPath = path.join(scratchDir, 'last-gate-receipt.json');

    // 1. Negative control: failed receipt (exit_code = 1) MUST block even though gate-auto command ran!
    fs.writeFileSync(
      receiptPath,
      JSON.stringify({
        timestamp: '2026-12-30T19:10:00Z',
        git_tree_sha: shaAfterFirstEdit,
        impact_class: 'single_leaf',
        commands: ['cargo test --locked -p nodectl-dom-share -p nodectl-assemble'],
        exit_code: 1,
      })
    );
    const blockedFailed = runHook('stop.mjs', {
      cwd: tmpRepo,
      transcriptPath: transcript,
      terminationReason: 'NO_TOOL_CALL',
      continuationActive: false,
      fullyIdle: true,
    });
    assert.equal(blockedFailed.decision, 'continue');
    assert.match(blockedFailed.reason, /exit_code=1/);

    // 2. Positive control: valid receipt (exit_code = 0 + matching git_tree_sha) passes cleanly
    fs.writeFileSync(
      receiptPath,
      JSON.stringify({
        timestamp: '2026-12-30T19:11:00Z',
        git_tree_sha: shaAfterFirstEdit,
        impact_class: 'single_leaf',
        commands: ['cargo test --locked -p nodectl-dom-share -p nodectl-assemble'],
        exit_code: 0,
      })
    );
    const passedValid = runHook('stop.mjs', {
      cwd: tmpRepo,
      transcriptPath: transcript,
      terminationReason: 'NO_TOOL_CALL',
      continuationActive: false,
      fullyIdle: true,
    });
    assert.deepEqual(passedValid, {});

    // 3. Negative control: modifying the file AFTER receipt generation makes the receipt stale and MUST block!
    fs.writeFileSync(backendFile, 'pub fn share() -> u32 { 3 }\n');
    const blockedStale = runHook('stop.mjs', {
      cwd: tmpRepo,
      transcriptPath: transcript,
      terminationReason: 'NO_TOOL_CALL',
      continuationActive: false,
      fullyIdle: true,
    });
    assert.equal(blockedStale.decision, 'continue');
    assert.match(blockedStale.reason, /stale/);
  } finally {
    fs.rmSync(tmpRepo, { recursive: true, force: true });
  }
});
