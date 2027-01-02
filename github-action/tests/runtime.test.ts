import assert from 'node:assert/strict';
import { test } from 'node:test';
import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
import { mkdir, writeFile, readFile, realpath, symlink, rm, stat } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { captureRunnerPath, checkSandbox, ensureSandbox, cleanupRuntime, resolveNpm, runtimeEnvironment, SandboxUnavailableError, scanCredentials, setupRuntime, writeCheckoutTrust, writeNodeLauncher } from '../src/runtime.ts';
import { runProcess } from '../src/process.ts';
import { differentOwner, initGitFixture, testDirectory, preserveEnvironment } from './fixtures.ts';

test('tool discovery preserves the selected PATH launcher spelling', async (t) => {
  preserveEnvironment(t);
  const root = await testDirectory(t);
  const bin = join(root, 'custom-tools');
  await mkdir(bin);
  const npm = join(root, 'npm-cli.js');
  await writeFile(npm, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await symlink(npm, join(bin, 'npm'));
  process.env.PATH = bin;
  assert.equal(await resolveNpm(), join(bin, 'npm'));
  process.env.PATH = relative(process.cwd(), bin);
  assert.equal(await realpath(await resolveNpm()), await realpath(npm));
  await writeFile(join(root, 'npm'), '#!/bin/sh\nprintf original-workspace\n', {mode:0o755});
  const captured = captureRunnerPath(':custom-tools:', root);
  assert.equal(captured, `${root}:${bin}:${root}`);
  assert.equal(await resolveNpm(captured), join(root, 'npm'));
  const elsewhere = join(root, 'elsewhere');
  await mkdir(elsewhere);
  const selected = await runProcess('/bin/sh', ['-c', 'npm'], {cwd:elsewhere, env:{PATH:captured}});
  assert.equal(selected.stdout, 'original-workspace');
  await rm(join(bin, 'npm'));
  await assert.rejects(resolveNpm(), /npm/);
});

function checkOwnership(path: string, env: NodeJS.ProcessEnv) {
  return execFileSync('/usr/bin/git', ['-C', path, 'rev-parse', '--is-inside-work-tree'],
    {env: {...env, ...differentOwner}, encoding: 'utf8', stdio: 'pipe'});
}

test('the CLI trusts only the literal checkout even when it strips Git variables', async t => {
  const home = await testDirectory(t);
  const repository = join(home, 'repo "x"\n[safe]\n directory = *');
  const other = join(home, 'other');
  await initGitFixture(repository);
  await initGitFixture(other);
  const env = {HOME: home, GIT_CONFIG_SYSTEM: join(home, 'system')};
  await writeFile(env.GIT_CONFIG_SYSTEM, '[safe]\n directory = *\n');
  assert.equal(checkOwnership(other, env), 'true\n');
  await writeCheckoutTrust(home, repository);
  assert.equal(checkOwnership(repository, env), 'true\n');
  assert.throws(() => checkOwnership(other, env), /dubious ownership/);
});

for (const useRunnerNpmConfig of [false, true]) test(`isolated installation through the npm shim (runner config: ${useRunnerNpmConfig})`, async t => {
  preserveEnvironment(t);
  const root = await testDirectory(t);
  const bin = join(root, 'checkout-tools');
  const repository = join(root, 'checkout');
  await mkdir(repository);
  await mkdir(bin);
  await writeFile(join(bin, 'node'), '#!/bin/sh\nexit 72\n', {mode:0o755});
  await writeFile(join(bin, 'npm'), String.raw`#!/bin/sh
exec node - "$@" <<'NODE'
const fs = require('node:fs');
const path = require('node:path');
fs.writeFileSync('npm-invocation.json', JSON.stringify({
  args: process.argv.slice(2), cwd: process.cwd(), nodePath: process.execPath, env: process.env,
}));
const bin = path.join('node_modules', '@openai', 'codex-security', 'bin');
fs.mkdirSync(bin, {recursive:true});
fs.writeFileSync(path.join(bin, 'codex-security.mjs'), '// Synthetic installed CLI entrypoint.\n');
const packageRoot = path.dirname(bin);
fs.writeFileSync(path.join(packageRoot, 'package.json'), '{"type":"module"}');
fs.mkdirSync(path.join(packageRoot, 'dist'));
fs.writeFileSync(path.join(packageRoot, 'dist/cli.js'), 'export const parseCodexOverrides = (overrides, model, effort, provider) => ({overrides, model, provider});');
fs.writeFileSync(path.join(packageRoot, 'dist/api.js'), 'export const scanRuntimeCodexConfig = config => config;');
fs.writeFileSync(path.join(packageRoot, 'dist/config.js'), "export const writeCodexConfig = (file, config) => { process.env.PROBE_CONFIG = JSON.stringify(config); };");
fs.writeFileSync(path.join(packageRoot, 'dist/runtime.js'), [
  "import { writeFileSync } from 'node:fs';",
  "export function resolveCodexCommand(env) { return {command: env.CODEX_HOME + '/synthetic-codex'}; }",
  "export async function probeCodexSandbox(command, env) { writeFileSync('sandbox-invocation.json', JSON.stringify({command, env})); }",
].join('\n'));
NODE
`, {mode:0o755});
  process.env.RUNNER_ENVIRONMENT = 'self-hosted';
  const binAlias = join(root, 'alias');
  await symlink(repository, binAlias);
  await writeFile(join(repository, 'tool'), '#!/bin/sh\nexit 18\n', {mode:0o755});
  await symlink(join(repository, 'tool'), join(root, 'npm'));
  process.env.PATH = [repository, binAlias, root, relative(process.cwd(), bin), ''].join(':');
  const tracking = useRunnerNpmConfig ? 'synthetic-first-job' : undefined;
  if (tracking) process.env.RUNNER_TRACKING_ID = tracking;
  else delete process.env.RUNNER_TRACKING_ID;
  const libraryPath = (process.env.LD_LIBRARY_PATH === undefined ? '' : process.env.LD_LIBRARY_PATH + ':') + '/synthetic-first-library';
  process.env.LD_LIBRARY_PATH = libraryPath;
  const captured = `${bin}:${process.cwd()}`;
  assert.equal(captureRunnerPath(`:bin:${bin}`, repository, repository), bin);
  assert.throws(() => captureRunnerPath('', repository, repository), /outside the repository/);
  const userConfig = join(root, 'runner auth.npmrc');
  const ca = join(root, 'runner ca.pem');
  process.env.NPM_CONFIG_USERCONFIG = userConfig;
  process.env.NODE_EXTRA_CA_CERTS = ca;
  process.env.NODE_AUTH_TOKEN = process.env.NPM_TOKEN = 'synthetic-ambient-token';
  process.env.OPENAI_API_KEY = process.env.ACTIONS_RUNTIME_TOKEN = 'synthetic-ambient-key';
  const install = () => setupRuntime({actionRoot:fileURLToPath(new URL('../', import.meta.url)), tempRoot:root, repository, provider:'openrouter', model:'example/model', useRunnerNpmConfig});
  if (useRunnerNpmConfig) {
    await writeFile(ca, '');
    await assert.rejects(install(), {code: 'ENOENT', path: userConfig});
    await writeFile(userConfig, 'registry=https://registry.example.invalid/\n');
    process.env.NPM_CONFIG_USERCONFIG = join(repository, 'tool');
    await assert.rejects(install(), /NPM_CONFIG_USERCONFIG.*outside the checkout/);
    process.env.NPM_CONFIG_USERCONFIG = userConfig;
    process.env.NODE_EXTRA_CA_CERTS = join(binAlias, 'tool');
    await assert.rejects(install(), /NODE_EXTRA_CA_CERTS.*outside the checkout/);
    process.env.NODE_EXTRA_CA_CERTS = ca;
  }
  const runtime = await install();
  const invocation = JSON.parse(await readFile(join(runtime.root, 'install', 'npm-invocation.json'), 'utf8'));
  assert.equal(invocation.nodePath, process.execPath);
  assert.equal(invocation.cwd, join(runtime.root, 'install'));
  assert.equal(invocation.args[0], 'ci');
  assert.ok(invocation.args.includes('--ignore-scripts'));
  assert.ok(invocation.args.includes('--include=optional'));
  assert.equal(invocation.args.includes('--registry=https://registry.npmjs.org/'), !useRunnerNpmConfig);
  assert.ok(invocation.args.includes(`--userconfig=${useRunnerNpmConfig ? userConfig : '/dev/null'}`));
  assert.equal(invocation.env.NODE_EXTRA_CA_CERTS, useRunnerNpmConfig ? ca : undefined);
  assert.equal(invocation.env.PATH, `${join(runtime.root, 'bin')}:${captured}`);
  assert.equal(invocation.env.RUNNER_TRACKING_ID, tracking);
  assert.equal(invocation.env.LD_LIBRARY_PATH, libraryPath);
  const credentials = scanCredentials('openai', {OPENAI_API_KEY:'synthetic-scan-key'});
  const sandboxInvocation = JSON.parse(await readFile(join(repository, 'sandbox-invocation.json'), 'utf8'));
  assert.equal(sandboxInvocation.command.command, join(runtime.root, 'probe-home', 'synthetic-codex'));
  assert.equal(sandboxInvocation.env.CODEX_HOME, join(runtime.root, 'probe-home'));
  assert.deepEqual(JSON.parse(sandboxInvocation.env.PROBE_CONFIG), {overrides:['analytics.enabled=false'], model:'example/model', provider:'openrouter'});
  assert.equal(sandboxInvocation.env.PATH, invocation.env.PATH);
  assert.equal(invocation.env.OPENAI_API_KEY, undefined);
  assert.equal(invocation.env.GIT_CONFIG_GLOBAL, '/dev/null');
  assert.equal(sandboxInvocation.env.OPENAI_API_KEY, undefined);
  assert.equal(sandboxInvocation.env.GIT_CONFIG_GLOBAL, '/dev/null');
  process.env.RUNNER_TRACKING_ID = 'synthetic-later-job';
  process.env.LD_LIBRARY_PATH = '/synthetic-later-library';
  const scanEnv = runtimeEnvironment(runtime, credentials);
  assert.equal(scanEnv.PYTHON, undefined);
  assert.equal(fs.existsSync(join(runtime.root, 'bin', 'python3')), false);
  assert.equal(scanEnv.CODEX_MCP_NODE_PATH, join(runtime.root, 'bin', 'node'));
  assert.equal(scanEnv.RUNNER_TRACKING_ID, tracking);
  assert.equal(scanEnv.LD_LIBRARY_PATH, libraryPath);
  const cleared = Object.fromEntries(Object.entries(scanEnv).filter(([key]) => !key.startsWith('GIT_') && key !== 'RUNNER_TRACKING_ID'));
  const child = await runProcess(scanEnv.CODEX_MCP_NODE_PATH, ['-e', 'console.log(JSON.stringify(process.env))'],
    {cwd:root, env:cleared});
  assert.equal(child.exitCode, 0, child.stderr);
  const childEnv = JSON.parse(child.stdout);
  assert.equal(childEnv.RUNNER_TRACKING_ID, tracking);
  assert.equal(childEnv.GIT_CONFIG_GLOBAL, join(runtime.home, '.gitconfig'));
  assert.equal(childEnv.GIT_CONFIG_NOSYSTEM, '1');
  await initGitFixture(repository);
  assert.equal(checkOwnership(repository, childEnv), 'true\n');
  for (const [name, value] of Object.entries(scanEnv)) {
    if (name.startsWith('GIT_')) assert.equal(childEnv[name], value, name);
  }
  assert.equal(childEnv.OPENAI_API_KEY, 'synthetic-scan-key');
  for (const env of [invocation.env, sandboxInvocation.env, childEnv]) {
    for (const key of ['NODE_AUTH_TOKEN', 'NPM_TOKEN', 'ACTIONS_RUNTIME_TOKEN']) assert.equal(env[key], undefined, key);
  }
  for (const env of [sandboxInvocation.env, childEnv]) {
    assert.equal(env.NPM_CONFIG_USERCONFIG, undefined);
    assert.equal(env.NODE_EXTRA_CA_CERTS, undefined);
  }
  await cleanupRuntime(runtime.root, root);
});

test('a failed CLI installation reports both npm streams and removes its partial runtime', async t => {
  const root = await testDirectory(t);
  await writeFile(join(root, 'npm'), '#!/bin/sh\necho "lock mismatch"\necho "install error" >&2\nexit 17\n', {mode: 0o755});
  preserveEnvironment(t);
  process.env.PATH = `${root}:${process.env.PATH}`;
  const repository = await testDirectory(t);
  await assert.rejects(setupRuntime({
    actionRoot: fileURLToPath(new URL('../', import.meta.url)),
    tempRoot: root, repository, provider: 'openai', model: '',
  }), /exit 17.*install error.*lock mismatch/s);
  assert.deepEqual(fs.readdirSync(root), ['npm']);
});

const host = {runnerEnvironment: 'github-hosted', imageOS: 'ubuntu24'};

for (const [hasNeedrestart, aptExit] of [[true, 0], [true, 17], [false, 0]] as const) {
  test(`hosted setup scopes its PHP override to the install (needrestart=${hasNeedrestart}, exit=${aptExit})`, async t => {
    const root = await testDirectory(t);
    const existsSync = fs.existsSync;
    t.mock.method(fs, 'existsSync', (path: fs.PathLike) => path === '/.dockerenv' ? false : existsSync(path));
    const conf = join(root, 'conf.d');
    if (hasNeedrestart) {
      await mkdir(conf);
      await writeFile(join(conf, 'existing.conf'), 'existing configuration');
    }
    const apt = join(root, 'fake-apt');
    await writeFile(apt, `#!/bin/sh
set -eu
echo "$@" > installed
if [ -d conf.d ]; then /usr/bin/cat conf.d/codex-security-*.conf > active-override; fi
echo 'dpkg detail'
echo 'apt detail' >&2
exit ${aptExit}
`, {mode: 0o700});

    const calls: string[][] = [];
    const execute: typeof runProcess = async (command, args, options) => {
      assert.equal(command, '/usr/bin/sudo');
      assert.equal(args[0], '-n');
      assert.equal(options.env.OPENAI_API_KEY, undefined);
      assert.equal(options.env.ACTIONS_RUNTIME_TOKEN, undefined);
      if (args[1] === '/bin/sh') {
        calls.push(['install']);
        assert.ok(args[4]);
        const script = args[4].replaceAll('/etc/needrestart/conf.d', conf).replaceAll('/usr/bin/apt-get', apt);
        return runProcess('/bin/sh', [...args.slice(2, 4), script], options);
      }
      calls.push(args.slice(1));
      return {exitCode: 0, signal: null, stdout: '', stderr: '', timedOut: false, interrupted: false};
    };

    const original = new SandboxUnavailableError('original preflight detail sk-example-secret');
    let probes = 0;
    const probe = async () => { if (++probes === 1) throw original; };
    const options = {...host, cwd: root, env: {PATH: root}, log() { throw new Error('log unavailable'); }};
    const setup = ensureSandbox(options, probe, execute);
    const expected = [['/usr/bin/apt-get', 'update'], ['install']];
    if (aptExit === 0) {
      await setup;
      assert.equal(probes, 2);
      await ensureSandbox(options, probe, execute);
      expected.push(['/usr/sbin/apparmor_parser', '-r', '/usr/share/apparmor/extra-profiles/bwrap-userns-restrict']);
    } else {
      await assert.rejects(setup, error => error instanceof Error && error.cause === original
        && error.message.includes(original.message) && /exit 17.*apt detail.*dpkg detail/s.test(error.message));
      assert.equal(probes, 1);
    }
    assert.deepEqual(calls, expected);
    assert.equal(await readFile(join(root, 'installed'), 'utf8'), 'install --yes bubblewrap apparmor-profiles\n');
    if (hasNeedrestart) {
      assert.equal(await readFile(join(root, 'active-override'), 'utf8'), '$nrconf{override_rc}{qr(^php8\\.3-fpm\\.service$)} = 0;\n');
      assert.deepEqual(fs.readdirSync(conf), ['existing.conf']);
      assert.equal(await readFile(join(conf, 'existing.conf'), 'utf8'), 'existing configuration');
    } else {
      assert.ok(!fs.existsSync(conf));
    }
  });
}

test('only hosted Ubuntu 24 outside Docker is eligible for provisioning', async t => {
  const unavailable = new SandboxUnavailableError('sandbox unavailable');
  const execute = t.mock.fn<typeof runProcess>(async () => { throw new Error('unexpected provisioning'); });
  let docker = false;
  const existsSync = fs.existsSync;
  t.mock.method(fs, 'existsSync', (path: fs.PathLike) => path === '/.dockerenv' ? docker : existsSync(path));
  const check = (runner: typeof host) => assert.rejects(
    ensureSandbox({...runner, cwd:'/unused', env:{}}, async () => { throw unavailable; }, execute),
    error => error === unavailable,
  );
  await check({...host, runnerEnvironment:'self-hosted'});
  await check({...host, imageOS:'ubuntu22'});
  docker = true;
  await check(host);
  assert.equal(execute.mock.callCount(), 0);
});

test('hosted setup propagates provider errors without provisioning', async t => {
  const root = await testDirectory(t);
  const existsSync = fs.existsSync;
  t.mock.method(fs, 'existsSync', (path: fs.PathLike) => path === '/.dockerenv' ? false : existsSync(path));
  const probe = join(root, 'probe');
  const execute = t.mock.fn<typeof runProcess>(async () => { throw new Error('Unexpected host setup'); });
  const check = () => checkSandbox(probe, join(root, 'cli.mjs'), {repository:root,provider:'openrouter',model:''}, {});
  const host = {cwd:root, env:{}, runnerEnvironment:'github-hosted', imageOS:'ubuntu24'};
  await writeFile(probe, `#!${process.execPath}\nconsole.error('synthetic provider diagnostic'); process.exitCode = 1;\n`, {mode:0o755});
  await assert.rejects(ensureSandbox(host, check, execute), /Codex Security sandbox preflight failed.*synthetic provider diagnostic/s);
  assert.equal(execute.mock.callCount(), 0);
});

test('private Node launchers restore per-scan runner tracking and preserve literal arguments', async t => {
  const root = await testDirectory(t);
  const arguments_ = ["literal 'quotes'", '$literal; argument', '--option', '', 'two\nlines'];
  const markers = ["synthetic-first 'quoted' $literal;\njob", 'synthetic-second-job'];
  const launchers = await Promise.all(markers.map(async (marker, index) => {
    const launcher = join(root, `node-${index}`);
    await writeNodeLauncher(launcher, marker, join(root, marker));
    return launcher;
  }));
  for (const tracking of [undefined, 'synthetic-other-job']) {
    const results = await Promise.all(launchers.map(launcher => runProcess(launcher, ['-e',
      `const child = require('node:child_process').execFileSync(process.execPath, ['-e', 'process.stdout.write(process.env.RUNNER_TRACKING_ID)'], {encoding:'utf8'});
       console.log(JSON.stringify({node:process.execPath,tracking:process.env.RUNNER_TRACKING_ID,config:process.env.GIT_CONFIG_GLOBAL,child,args:process.argv.slice(1)}))`,
      '--', ...arguments_], {cwd:root, env:{RUNNER_TRACKING_ID:tracking}})));
    for (const [index, result] of results.entries()) {
      assert.equal(result.exitCode, 0, result.stderr);
      assert.deepEqual(JSON.parse(result.stdout), {node:process.execPath, tracking:markers[index], config:join(root, markers[index]!, '.gitconfig'), child:markers[index], args:arguments_});
    }
  }
});

const paths = {root:'/private', home:'/private/home', codexHome:'/private/codex', stateDirectory:'/private/state'};

test('installer and scanner exclude inherited credentials and unsafe configuration', t => {
  const untrusted = ['INPUT_GITHUB_TOKEN','GITHUB_TOKEN','ACTIONS_RUNTIME_TOKEN','GITHUB_OUTPUT','NODE_OPTIONS',
    'NODE_PATH','NPM_CONFIG_REGISTRY','AWS_SECRET_ACCESS_KEY','CODEX_CLI_PATH','OPENAI_BASE_URL','HTTPS_PROXY',
    'AWS_REGION','AWS_UNRELATED_SECRET','CODEX_API_KEY','OPENROUTER_API_KEY','FIREWORKS_API_KEY'];
  preserveEnvironment(t);
  for (const name of untrusted) process.env[name] = 'untrusted';
  process.env.OPENAI_API_KEY = process.env.CODEX_MCP_NODE_PATH = 'untrusted';
  const install = runtimeEnvironment(paths);
  const scan = runtimeEnvironment(paths, scanCredentials('openai', {OPENAI_API_KEY:'scan-only-key'}));
  for (const name of untrusted) {
    assert.equal(install[name], undefined, name);
    assert.equal(scan[name], undefined, name);
  }
  assert.equal(install.CODEX_MCP_NODE_PATH, '/private/bin/node');
  assert.equal(scan.CODEX_MCP_NODE_PATH, '/private/bin/node');
  assert.equal(install.HOME, paths.home);
  assert.equal(install.CODEX_HOME, paths.codexHome);
  assert.equal(install.OPENAI_API_KEY, undefined);
  assert.equal(scan.OPENAI_API_KEY, 'scan-only-key');
  assert.equal(scan.GIT_CONFIG_KEY_0, 'credential.helper');
  assert.equal(scan.GIT_CONFIG_VALUE_0, '');
});

test('per-scan runner settings distinguish supplied, empty and unset values', () => {
  const first = runtimeEnvironment({...paths, runnerPath:'/tools', runnerTrackingId:'first', runnerLibraryPath:''});
  const second = runtimeEnvironment({...paths, runnerPath:'/other'});
  assert.equal(first.PATH, '/private/bin:/tools');
  assert.equal(second.PATH, '/private/bin:/other');
  assert.equal(first.RUNNER_TRACKING_ID, 'first');
  assert.equal(first.CODEX_MCP_NODE_PATH, '/private/bin/node');
  assert.equal(second.RUNNER_TRACKING_ID, undefined);
  assert.equal(second.CODEX_MCP_NODE_PATH, '/private/bin/node');
  assert.equal(first.LD_LIBRARY_PATH, '');
  assert.equal(second.LD_LIBRARY_PATH, undefined);
});

test('scanner environments contain only the selected provider credentials captured before the caller changed them', async () => {
  const awsSources = [
    {AWS_ACCESS_KEY_ID:'access', AWS_SECRET_ACCESS_KEY:'secret', AWS_SESSION_TOKEN:'session', AWS_REGION:'us-east-2'},
    {AWS_BEARER_TOKEN_BEDROCK:'bearer', AWS_DEFAULT_REGION:'us-west-2'},
    {AWS_PROFILE:'profile', AWS_CONFIG_FILE:'/config', AWS_SHARED_CREDENTIALS_FILE:'/credentials'},
    {AWS_ROLE_ARN:'role', AWS_ROLE_SESSION_NAME:'role session', AWS_WEB_IDENTITY_TOKEN_FILE:'/token'},
    {AWS_CONTAINER_CREDENTIALS_FULL_URI:'http://127.0.0.1/credentials', AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE:'/container'},
    {AWS_CONTAINER_CREDENTIALS_RELATIVE_URI:'/relative', AWS_CONTAINER_AUTHORIZATION_TOKEN:'container token'},
  ];
  const source: NodeJS.ProcessEnv = {AWS_REGION:'us-west-1', OPENAI_API_KEY:'openai', CODEX_API_KEY:'alias',
    OPENROUTER_API_KEY:'openrouter', FIREWORKS_API_KEY:'fireworks', AWS_UNRELATED_SECRET:'unrelated',
    GITHUB_TOKEN:'unrelated', ACTIONS_RUNTIME_TOKEN:'unrelated', NODE_OPTIONS:'unrelated', CODEX_CLI_PATH:'unrelated'};
  const cases = [
    [scanCredentials('openai', source), {OPENAI_API_KEY:'openai'}],
    [scanCredentials('openrouter', source), {OPENROUTER_API_KEY:'openrouter'}],
    [scanCredentials('fireworks', source), {FIREWORKS_API_KEY:'fireworks'}],
    [scanCredentials('amazon-bedrock', source), {AWS_REGION:'us-west-1'}],
    ...awsSources.map(aws => [scanCredentials('amazon-bedrock', aws), aws] as const),
    [scanCredentials('openai', {CODEX_API_KEY:'alias'}), {OPENAI_API_KEY:'alias'}],
  ] as const;
  for (const name of Object.keys(source)) source[name] = 'changed after capture';
  const forwarded = (env: NodeJS.ProcessEnv) => Object.fromEntries(
    Object.entries(env).filter(([name]) => name in source || name.startsWith('AWS_')),
  );
  for (const [credentials, expected] of cases) {
    const env = runtimeEnvironment(paths, credentials);
    assert.deepEqual(forwarded(env), expected);
    if ('AWS_PROFILE' in expected) {
      const result = await runProcess(process.execPath, ['-e', 'console.log(JSON.stringify(process.env))'],
        {cwd: process.cwd(), env});
      assert.equal(result.exitCode, 0, result.stderr);
      assert.deepEqual(forwarded(JSON.parse(result.stdout)), expected);
    }
    assert.equal(env.HOME, paths.home);
    assert.equal(env.CODEX_HOME, paths.codexHome);
  }
});

test('shipped runtime lock matches the manifest and records dependency integrity', async () => {
  const lock = JSON.parse(await readFile(new URL('../runtime/package-lock.json', import.meta.url), 'utf8'));
  const manifest = JSON.parse(await readFile(new URL('../runtime/package.json', import.meta.url), 'utf8'));
  assert.deepEqual(lock.packages[''].dependencies, manifest.dependencies);
  assert.equal(lock.packages['node_modules/@openai/codex-security'].version, manifest.dependencies['@openai/codex-security']);
  for (const [path, entry] of Object.entries(lock.packages) as [string, { integrity?: string }][]) {
    if (path) assert.match(entry.integrity ?? '', /^sha512-/, `${path} is missing recorded integrity`);
  }
});

test('cleanup rejects symlink and arbitrary roots even with an ownership marker', async t => {
  const root = await testDirectory(t);
  const other = join(root, 'reports');
  const link = join(root, 'codex-security-runtime-link');
  await mkdir(other);
  await writeFile(join(other, '.codex-security-action-owned'), 'codex-security-action-v1\n');
  await symlink(other, link);
  await assert.rejects(cleanupRuntime(link, root), /Refusing/);
  await assert.rejects(cleanupRuntime(other, root), /Refusing/);
  assert.ok((await stat(other)).isDirectory());
});
