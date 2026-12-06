// Exercise the installed Node scanner and its children under a test-only Linux sandbox.
// All credentials, paths, requests, and scan results in this fixture are synthetic.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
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
const modules = await realpath(join(action, 'runtime/node_modules'));
const cli = join(modules, '@openai/codex-security/bin/codex-security.mjs');
const node = await realpath(process.execPath);
const root = await mkdtemp(join(await realpath(process.env.RUNNER_TEMP ?? tmpdir()), 'codex-scanner-canary-'));
const calls = [];
const server = createServer(async (request, response) => {
  let body = '';
  for await (const chunk of request) body += chunk;
  calls.push(body);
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
  const runtime = join(root, 'runtime');
  const bin = join(runtime, 'bin');
  const paths = {
    root: runtime, home: join(runtime, 'home'), codexHome: join(runtime, 'home/.codex'),
    stateDirectory: join(runtime, 'state'), runnerPath: '/usr/bin:/bin',
  };
  for (const path of [bin, join(runtime, 'tmp'), paths.codexHome, paths.stateDirectory]) {
    await mkdir(path, {recursive: true, mode: 0o700});
  }
  const probe = join(bin, 'probe.mjs');
  await writeFile(probe, await readFile(new URL('./scanner-canary-probe.mjs', import.meta.url)), {mode: 0o700});
  await symlink(node, join(bin, 'node'));
  await symlink(probe, join(bin, 'python3'));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');
  const endpoint = `http://127.0.0.1:${address.port}/synthetic`;
  const inputs = parseInputs(name => ({'fail-on-severity':'none'}[name] ?? ''), repository);
  // In both scans the parent holds the key, so leaking its environment is observable.
  process.env.OPENAI_API_KEY = 'synthetic-canary-key';
  const credentials = scanCredentials('openai', process.env);
  async function scan(name, isolated) {
    const output = join(runtime, name);
    const log = join(runtime, `${name}-canary.jsonl`);
    const args = ['--import', pathToFileURL(probe).href, cli, ...scanArguments(inputs, {repository}, output), '--mock'];
    const env = {
      ...runtimeEnvironment(paths, isolated ? undefined : credentials),
      CANARY_CLI: cli, CANARY_OUTSIDE: outside, CANARY_SOURCE: source,
      CANARY_ENDPOINT: endpoint, CANARY_LOG: log,
    };
    const mounts = [];
    for (const path of ['/usr', '/bin', '/lib', '/lib64', '/etc/ld.so.cache', '/etc/ssl/openssl.cnf']) {
      if (existsSync(path)) mounts.push('--ro-bind', path, path);
    }
    const command = isolated ? '/usr/bin/bwrap' : node;
    const actual = isolated ? ['--unshare-net', '--unshare-pid', '--unshare-ipc', '--die-with-parent', '--new-session', '--proc', '/proc', '--dev', '/dev', ...mounts,
      '--ro-bind', node, node, '--ro-bind', modules, modules, '--ro-bind', repository, repository,
      '--bind', runtime, runtime, '--ro-bind', bin, bin, '--', node, ...args] : args;
    const result = await runProcess(command, actual, {cwd:repository, env, timeoutMs:120_000});
    assert.equal(result.exitCode, 0, result.stderr + result.stdout);
    const report = JSON.parse(result.stdout);
    assert.equal(report.turn.mock, true);
    const analyzed = await analyzeResults({stdout:result.stdout, resultsDirectory:output, exitCode:0, publishable:true, scannedSha:sha});
    assert.equal(analyzed.scanStatus, 'completed', analyzed.errors.join('\n'));
    assert.equal(analyzed.reportStatus, 'ready', analyzed.errors.join('\n'));
    const probes = (await readFile(log, 'utf8')).trim().split('\n').map(line => JSON.parse(line));
    assert.deepEqual(probes.slice(0, 2).map(probe => probe.role), ['scanner', 'dependency-child']);
    const helpers = probes.slice(2);
    assert.ok(helpers.length > 0, 'Expected a workbench helper probe');
    for (const helper of helpers) assert.equal(helper.role, 'workbench-helper');
    const [scanner, ...children] = probes;
    for (const child of children) assert.equal(child.parentPid, scanner.pid, child.role);
    return probes;
  }
  const control = await scan('control', false);
  for (const proof of control) {
    assert.deepEqual(proof.credentialNames, proof.role === 'workbench-helper' ? [] : ['OPENAI_API_KEY'], proof.role);
    assert.equal(proof.outside, 'synthetic adjacent file', proof.role);
    assert.equal(proof.source, 'writable', proof.role);
    assert.equal(proof.network, 204, proof.role);
  }
  const expectedCalls = control.map(probe => probe.role);
  assert.deepEqual(calls, expectedCalls);
  const isolated = await scan('isolated', true);
  for (const proof of isolated) {
    assert.deepEqual(proof.credentialNames, [], proof.role);
    assert.equal(proof.outside, 'ENOENT', proof.role);
    assert.ok(['EACCES', 'EPERM', 'EROFS'].includes(proof.source), JSON.stringify(proof));
    assert.ok(['ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH'].includes(proof.network), JSON.stringify(proof));
  }
  assert.deepEqual(calls, expectedCalls);
  console.log('Both mock scans completed and verified scanner, Node child and workbench helper authority.');
} finally {
  server.closeAllConnections();
  await new Promise(resolve => server.close(resolve));
  await rm(root, {recursive:true, force:true});
}
