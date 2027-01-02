// Runs the shipped Action and its real sandbox probe with dry-run and no secrets.
import { mkdir, mkdtemp, writeFile, readFile, realpath, rm, lstat } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import assert from 'node:assert/strict';
import { parse } from 'yaml';
import runtimeLock from '../runtime/package-lock.json' with { type: 'json' };
import { initGitFixture, outputValues } from '../tests/fixtures.ts';

const source = resolve(import.meta.dirname, '../..');
const cliVersion = runtimeLock.packages['node_modules/@openai/codex-security'].version;
const {runs} = parse(await readFile(join(source, 'action.yml'), 'utf8'));
const root = await mkdtemp(join(await realpath(tmpdir()), 'codex-action-linux-smoke-'));
try {
  const cwd = join(root, 'checkout');
  const git = await initGitFixture(cwd);
  git('remote', 'add', 'origin', 'https://github.com/example/smoke.git');
  await writeFile(join(cwd, 'app.js'), 'export const add = (a, b) => a + b;\n');
  git('add', '.');
  git('commit', '-m', 'fixture');
  const sha = git('rev-parse', 'HEAD');
  const env = {
    PATH: process.env.PATH, HOME: root, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
    GITHUB_ACTIONS: 'true', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_EVENT_PATH: join(root, 'event.json'),
    GITHUB_REPOSITORY: 'example/smoke', GITHUB_SHA: sha, GITHUB_REF: 'refs/heads/main',
    GITHUB_ACTOR: 'smoke', GITHUB_SERVER_URL: 'https://github.com', GITHUB_WORKSPACE: cwd,
    RUNNER_TEMP: root, RUNNER_TRACKING_ID: 'synthetic-smoke-job',
    RUNNER_ENVIRONMENT: process.env.RUNNER_ENVIRONMENT, ImageOS: process.env.ImageOS,
    GITHUB_OUTPUT: join(root, 'output'), GITHUB_STATE: join(root, 'state'), GITHUB_STEP_SUMMARY: join(root, 'summary'),
    'INPUT_DRY-RUN': 'true', INPUT_VERBOSE: 'true',
  };
  const readValues = async file => outputValues(await readFile(file, 'utf8'));
  const run = (entry, values = {}, status = 0) => {
    const result = spawnSync(process.execPath, [resolve(source, entry)], {
      cwd, env: {...env, ...values}, encoding: 'utf8', timeout: 600_000, maxBuffer: 8 * 1024 * 1024,
    });
    if (result.error) throw result.error;
    assert.equal(result.status, status, result.stdout + result.stderr);
    return result.stdout;
  };
  await writeFile(env.GITHUB_EVENT_PATH, '{}');
  for (const file of [env.GITHUB_OUTPUT, env.GITHUB_STATE, env.GITHUB_STEP_SUMMARY]) await writeFile(file, '');
  assert.match(run(runs.main), /Codex sandbox probe succeeded without model calls\./);
  const output = await readValues(env.GITHUB_OUTPUT);
  assert.equal(output['scan-status'], 'skipped');
  assert.equal(output['skip-reason'], 'dry-run');
  assert.equal(output['cli-version'], cliVersion);
  assert.equal(output['scanned-sha'], sha);
  assert.equal(output['sarif-upload-ready'], 'false');

  // Main normally cleans up. Post must remove an interrupted job's runtime using the saved state.
  const state = await readValues(env.GITHUB_STATE);
  const runtime = state['runtime-root'];
  assert.equal(state['runtime-temp-root'], root);
  assert.equal(dirname(runtime), root);
  await assert.rejects(lstat(runtime), {code: 'ENOENT'});
  await mkdir(runtime, {mode: 0o700});
  await writeFile(join(runtime, '.codex-security-action-owned'), 'codex-security-action-v1\n', {mode: 0o600});
  run(runs.post, {'STATE_runtime-root': runtime, 'STATE_runtime-temp-root': root});
  await assert.rejects(lstat(runtime), {code: 'ENOENT'});

  await writeFile(env.GITHUB_OUTPUT, '');
  const failure = run(runs.main, {INPUT_PROVIDER: 'openrouter', INPUT_MODEL: ''}, 1);
  assert.match(failure, /--model is required when using --provider openrouter/);
  const failureOutput = await readValues(env.GITHUB_OUTPUT);
  assert.equal(failureOutput['exit-code'], '2');
  assert.equal(failureOutput['cli-version'], cliVersion);
  console.log('Validated packaged Linux action, sandbox probe, dry-run, provider failure and post cleanup.');
} finally {
  await rm(root, {recursive: true, force: true});
}
