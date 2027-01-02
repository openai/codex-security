import assert from 'node:assert/strict';
import { test } from 'node:test';
import { tmpdir } from 'node:os';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { runProcess, safeLogLines } from '../src/process.ts';
import { testDirectory, preserveEnvironment } from './fixtures.ts';

test('child receives only supplied environment and literal arguments', async t => {
  preserveEnvironment(t);
  process.env.ACTION_TEST_SECRET = 'must-not-inherit';
  const value = '$(printf expanded); --anything';
  const result = await runProcess(process.execPath, ['-e', 'console.log(JSON.stringify({value: process.argv[1], secret: process.env.ACTION_TEST_SECRET}))', value], { cwd: tmpdir(), env: {} });
  assert.equal(result.exitCode, 0);
  assert.deepEqual(JSON.parse(result.stdout), { value });
});

test('every untrusted physical log line is prefixed and diagnostic text is preserved', () => {
  const value = 'sk-test/secret+value';
  const encoded = Buffer.from(value).toString('base64');
  const escaped = encodeURIComponent(value);
  const lines = safeLogLines(`::error::sk-test/\x1b[31msecret+value\r::add-mask::${encoded}\n::set-output name=x::${escaped}\u2028::warning::${value}`);
  assert.deepEqual(lines, [
    `[codex-security] ::error::${value}`,
    `[codex-security] ::add-mask::${encoded}`,
    `[codex-security] ::set-output name=x::${escaped}`,
    `[codex-security] ::warning::${value}`,
  ]);
});

test('legacy runner command markers are escaped anywhere in a diagnostic', () => {
  const lines = safeLogLines('##[warning]forged\nSynthetic diagnostic: ##[stop-commands]token\n#\x1b[31m#[add-mask]value');
  assert.deepEqual(lines, [
    '[codex-security] ##\\[warning]forged',
    '[codex-security] Synthetic diagnostic: ##\\[stop-commands]token',
    '[codex-security] ##\\[add-mask]value',
  ]);
});

test('stderr streams before exit with split diagnostic text and UTF-8 safely reassembled', async (t) => {
  const root = await testDirectory(t);
  const ack = join(root, 'ack');
  const logs: string[] = [];
  let acknowledged: Promise<void> | undefined;
  const result = await runProcess(process.execPath, ['-e', `
    const fs = require('node:fs');
    process.stdout.write('private structured output');
    process.stderr.write('::warning::split-');
    setTimeout(() => {
      process.stderr.write(Buffer.concat([Buffer.from('secret '), Buffer.from('🔎').subarray(0, 2)]));
      setTimeout(() => {
        process.stderr.write(Buffer.concat([Buffer.from('🔎').subarray(2), Buffer.from(' ready\\n')]));
        const poll = setInterval(() => {
          if (fs.existsSync(process.argv[1])) {
            clearInterval(poll);
            process.stderr.write('final line without newline');
          }
        }, 10);
      }, 20);
    }, 20);
  `, ack], {cwd: root, env: {}, timeoutMs: 5000, log: line => {
    logs.push(line);
    if (line.includes('ready')) acknowledged = writeFile(ack, 'logged while running');
  }});
  await acknowledged;
  assert.equal(result.exitCode, 0);
  assert.equal(result.timedOut, false);
  assert.equal(result.stdout, 'private structured output');
  assert.deepEqual(logs, ['[codex-security] ::warning::split-secret 🔎 ready', '[codex-security] final line without newline']);
});

test('optional diagnostic logging failures do not stop the child or lose captured output', async () => {
  const result = await runProcess(process.execPath, ['-e', `
    process.stderr.write('ready\\n');
    setTimeout(() => {
      process.stdout.write('completed result');
      process.stderr.write('final diagnostic');
    }, 20);
  `], {cwd: tmpdir(), env: {}, log: () => { throw new Error('log destination unavailable'); }});
  assert.equal(result.exitCode, 0);
  assert.equal(result.stdout, 'completed result');
  assert.equal(result.stderr, 'ready\nfinal diagnostic');
});

for (const timeoutMs of [undefined, 1000]) {
  test(`exited children release inherited descendant pipes ${timeoutMs === undefined ? 'without' : 'with'} an explicit timeout`, {timeout:5000}, async (t) => {
    const logs: string[] = [];
    const result = await runProcess(process.execPath, ['-e', String.raw`
      const { spawn } = require('node:child_process');
      spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'],
        {stdio:['ignore', 'inherit', 'inherit']}).unref();
      process.stderr.write('early diagnostic\n');
      process.stdout.write(JSON.stringify({detail:'x'.repeat(256 * 1024)}),
        () => process.stderr.write('final diagnostic 🔎'));
    `], {cwd:tmpdir(), env:{}, ...(timeoutMs !== undefined && {timeoutMs}), signal:t.signal, log:line => logs.push(line)});
    assert.equal(result.exitCode, 0);
    assert.equal(result.signal, null);
    assert.equal(result.timedOut, false);
    assert.equal(result.interrupted, false);
    assert.equal(JSON.parse(result.stdout).detail, 'x'.repeat(256 * 1024));
    assert.equal(result.stderr, 'early diagnostic\nfinal diagnostic 🔎');
    assert.deepEqual(logs, ['[codex-security] early diagnostic', '[codex-security] final diagnostic 🔎']);
  });
}

for (const [reason, when] of [['timeout', 'after'], ['abort', 'after'], ['abort', 'before']] as const) {
  test(`${reason} ${when} child exit releases pipes held by a detached descendant`, {
    timeout: 15_000, skip: process.platform === 'win32',
  }, async t => {
    t.mock.timers.enable({apis: ['setTimeout']});
    const kill = t.mock.method(process, 'kill');
    const controller = new AbortController();
    const descendant = `
      process.stderr.on('error', () => process.exit());
      const pulse = setInterval(() => console.error('holding'), 25);
      setTimeout(() => { clearInterval(pulse); console.error('expired'); }, 5000);
    `;
    const result = await runProcess(process.execPath, ['-e', `
      if (${when === 'before'}) {
        process.on('SIGTERM', () => process.exit(0));
        setTimeout(() => process.exit(1), 5000);
      }
      process.stdout.write('result');
      require('node:child_process').spawn(process.execPath, ['-e', ${JSON.stringify(descendant)}],
        {detached: true, stdio: ['ignore', 'inherit', 'inherit']}).unref();
    `], {cwd: tmpdir(), env: {}, ...(reason === 'timeout' && {timeoutMs: 200}), signal: controller.signal, log: () => {
      // The group cleanup signal tells us the child exited, independent of startup speed.
      if (when === 'after' && !kill.mock.callCount()) return;
      if (reason === 'timeout') t.mock.timers.tick(200);
      else controller.abort();
    }});
    assert.equal(result.exitCode, 0);
    assert.equal(result.signal, null);
    assert.equal(result.timedOut, reason === 'timeout');
    assert.equal(result.interrupted, reason === 'abort');
    assert.equal(result.stdout, 'result');
    assert.doesNotMatch(result.stderr, /expired/);
    assert.deepEqual(kill.mock.calls.map(call => call.arguments[1]), when === 'before' ? ['SIGTERM', 'SIGKILL'] : ['SIGKILL']);
  });
}

test('timeout terminates an owned process group', async () => {
  const result = await runProcess(process.execPath, ['-e', 'setInterval(()=>{},1000)'], { cwd: tmpdir(), env: {}, timeoutMs: 100 });
  assert.equal(result.timedOut, true);
  assert.notEqual(result.exitCode, 0);
});

test('timeout remains unsuccessful when the process handles termination with exit zero', {timeout:30_000}, async (t) => {
  t.mock.timers.enable({apis:['setTimeout']});
  const result = await runProcess(process.execPath, ['-e', 'process.on("SIGTERM",()=>process.exit(0));process.stderr.write("ready\\n");setInterval(()=>{},1000)'], {
    cwd:tmpdir(), env:{}, timeoutMs:200, signal:t.signal,
    log:line => { if (line === '[codex-security] ready') t.mock.timers.tick(200); },
  });
  assert.equal(result.exitCode, 0);
  assert.equal(result.timedOut, true);
});

test('AbortSignal stops a running child', async () => {
  const controller = new AbortController();
  const running = runProcess(process.execPath, ['-e', 'setInterval(()=>{},1000)'], { cwd: tmpdir(), env: {}, signal: controller.signal });
  controller.abort();
  const result = await running;
  assert.notEqual(result.exitCode, 0);
  assert.equal(result.interrupted, true);
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  test(`repeated ${signal} stays handled until process cleanup finishes`, async () => {
    const listeners = process.listenerCount(signal);
    const running = runProcess(process.execPath, ['-e', 'setTimeout(() => {}, 5000)'], {cwd: tmpdir(), env: {}});
    process.emit(signal);
    const handled = process.emit(signal);
    assert.equal((await running).interrupted, true);
    assert.equal(handled, true);
    assert.equal(process.listenerCount(signal), listeners);
  });
}

test('process launch rejects relative and missing executables', async t => {
  const cwd = await testDirectory(t);
  await assert.rejects(runProcess('node', [], { cwd, env: {} }), /absolute/);
  await assert.rejects(runProcess(join(cwd, 'missing'), [], { cwd, env: {} }), {code: 'ENOENT'});
});

test('long diagnostics stay intact and inert in both live logs and captured output', async () => {
  const length = 4 * 1024 * 1024 + 1;
  const logs: string[] = [];
  const result = await runProcess(process.execPath, ['-e', `
    process.stdout.write(JSON.stringify({detail:'x'.repeat(${length})}));
    process.stderr.write('::error::' + 'd'.repeat(${length}));
  `], {cwd: tmpdir(), env: {}, log: line => logs.push(line)});
  assert.equal(result.exitCode, 0);
  assert.equal(JSON.parse(result.stdout).detail.length, length);
  const diagnostic = '::error::' + 'd'.repeat(length);
  assert.equal(result.stderr, diagnostic);
  assert.deepEqual(logs, [`[codex-security] ${diagnostic}`]);
});
