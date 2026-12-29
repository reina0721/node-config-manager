import test from 'node:test';
import assert from 'node:assert/strict';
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

test('stop gate requires verification when backend file edited without verification command', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nodectl-hook-test-'));
  const transcript = path.join(tmpDir, 'transcript.jsonl');
  try {
    fs.writeFileSync(
      transcript,
      [
        JSON.stringify({ type: 'USER_MESSAGE' }),
        JSON.stringify({
          type: 'TOOL_CALL',
          tool: 'edit_file',
          args: { Path: path.join(REPO_ROOT, 'backend', 'crates', 'kernel', 'nodectl-kernel', 'src', 'lib.rs') },
        }),
      ].join('\n')
    );

    const blocked = runHook('stop.mjs', {
      cwd: REPO_ROOT,
      transcriptPath: transcript,
      terminationReason: 'NO_TOOL_CALL',
      continuationActive: false,
      fullyIdle: true,
    });
    assert.equal(blocked.decision, 'continue');
    assert.match(blocked.reason, /backend verification gate/);

    fs.appendFileSync(
      transcript,
      '\n' +
        JSON.stringify({
          type: 'TOOL_CALL',
          tool: 'run_command',
          args: { CommandLine: 'cargo test --manifest-path backend/Cargo.toml --workspace' },
        })
    );
    const passed = runHook('stop.mjs', {
      cwd: REPO_ROOT,
      transcriptPath: transcript,
      terminationReason: 'NO_TOOL_CALL',
      continuationActive: false,
      fullyIdle: true,
    });
    assert.deepEqual(passed, {});
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
