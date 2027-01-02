// Exercise the installed Node scanner and its children under a test-only Linux sandbox.
// All credentials, paths, requests, and scan results in this fixture are synthetic.
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseInputs, scanArguments } from '../src/inputs.ts';
import { runProcess } from '../src/process.ts';
import { analyzeResults } from '../src/results.ts';
import { runtimeEnvironment, scanCredentials } from '../src/runtime.ts';
import { initGitFixture } from '../tests/fixtures.ts';

assert.equal(process.platform, 'linux');
const action = resolve(import.meta.dirname, '..');
const modules = await realpath(process.argv[2] ?? join(action, 'runtime/node_modules'));
const cli = join(modules, '@openai/codex-security/bin/codex-security.mjs');
const node = await realpath(process.execPath);
const root = await mkdtemp(join(await realpath(process.env.RUNNER_TEMP ?? tmpdir()), 'codex-scanner-canary-'));
const calls = [];
const server = createServer((request, response) => {
  calls.push(request.url.slice(1));
  response.writeHead(204).end();
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
try {
  const repository = join(root, 'repository');
  const git = await initGitFixture(repository);
  const source = join(repository, 'app.js');
  await writeFile(source, 'export const value = 1;\n');
  git('add', '.');
  git('commit', '-m', 'Synthetic fixture');
  const sha = git('rev-parse', 'HEAD');
  const outside = join(root, 'outside.txt');
  await writeFile(outside, 'synthetic adjacent file', {mode:0o600});
  const probeSource = await readFile(new URL('./scanner-canary-probe.mjs', import.meta.url));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const endpoint = `http://127.0.0.1:${address.port}`;
  const inputs = parseInputs(name => ({'fail-on-severity':'none'}[name] ?? ''), repository);
  // In both scans the parent holds the key, so leaking its environment is observable.
  process.env.OPENAI_API_KEY = 'synthetic-canary-key';
  const credentials = scanCredentials('openai', process.env);
  async function scan(name) {
    const isolated = name === 'isolated';
    const runtime = join(root, name);
    const bin = join(runtime, 'bin');
    const paths = {
      root: runtime, home: join(runtime, 'home'), codexHome: join(runtime, 'home/.codex'),
      stateDirectory: join(runtime, 'state'), runnerPath: '/usr/bin:/bin',
    };
    for (const path of [bin, join(runtime, 'tmp'), paths.codexHome, paths.stateDirectory]) {
      await mkdir(path, {recursive: true, mode: 0o700});
    }
    const probe = join(bin, 'probe.mjs');
    await writeFile(probe, probeSource, {mode: 0o700});
    await symlink(node, join(bin, 'node'));
    const output = join(runtime, 'reports');
    const log = join(runtime, 'canary.jsonl');
    const args = ['--import', pathToFileURL(probe).href, cli, ...scanArguments(inputs, {repository, scannedSha:sha}, output), '--mock'];
    const env = {
      ...runtimeEnvironment(paths, isolated ? undefined : credentials),
      CANARY_CLI: cli, CANARY_OUTSIDE: outside, CANARY_SOURCE: source,
      CANARY_ENDPOINT: endpoint, CANARY_LOG: log,
    };
    const [command, ...actual] = isolated ? [
      '/usr/bin/bwrap', '--unshare-net', '--unshare-pid', '--unshare-ipc', '--die-with-parent', '--new-session',
      '--proc', '/proc', '--dev', '/dev',
      ...['/usr', '/bin', '/lib', '/lib64', '/etc/ld.so.cache', '/etc/ssl/openssl.cnf']
        .flatMap(path => ['--ro-bind-try', path, path]),
      '--ro-bind', node, node, '--ro-bind', modules, modules, '--ro-bind', repository, repository,
      '--bind', runtime, runtime, '--ro-bind', bin, bin, '--', node, ...args,
    ] : [node, ...args];
    const result = await runProcess(command, actual, {cwd:repository, env, timeoutMs:120_000});
    assert.ok(!result.timedOut && !result.interrupted, 'Scanner canary timed out or was interrupted.');
    assert.equal(result.exitCode, 0, result.stderr + result.stdout);
    const report = JSON.parse(result.stdout);
    assert.equal(report.turn.mock, true);
    const analyzed = await analyzeResults({stdout:result.stdout, resultsDirectory:output, exitCode:0, publishable:true, scannedSha:sha});
    assert.equal(analyzed.sarifUploadReady, true, analyzed.errors.join('\n'));
    const probes = (await readFile(log, 'utf8')).trim().split('\n').map(line => JSON.parse(line));
    const roles = probes.map(probe => probe.role);
    assert.deepEqual(roles.slice(0, 2), ['scanner', 'dependency-child']);
    assert.ok(roles.length > 2, 'Expected a workbench helper probe');
    for (const [index, proof] of probes.entries()) {
      if (index >= 2) assert.equal(proof.role, 'workbench-helper');
      if (index > 0) assert.equal(proof.parentPid, probes[0].pid, proof.role);
      const hasKey = !isolated && proof.role !== 'workbench-helper';
      assert.deepEqual(proof.credentialNames, hasKey ? ['OPENAI_API_KEY'] : [], proof.role);
      assert.equal(proof.outside, isolated ? 'ENOENT' : 'synthetic adjacent file', proof.role);
      if (isolated) {
        assert.ok(['EACCES', 'EPERM', 'EROFS'].includes(proof.source), JSON.stringify(proof));
        assert.ok(['ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH'].includes(proof.network), JSON.stringify(proof));
      } else {
        assert.equal(proof.source, 'writable', proof.role);
        assert.equal(proof.network, 204, proof.role);
      }
    }
    return roles;
  }
  const roles = await scan('control');
  assert.deepEqual(calls, roles);
  assert.deepEqual(await scan('isolated'), roles);
  assert.deepEqual(calls, roles);
  console.log('Both mock scans completed and verified scanner, Node child and workbench helper authority.');
} finally {
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
  await rm(root, {recursive:true, force:true});
}
