import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { mkdir, writeFile, readFile, realpath, symlink, rm, stat } from 'node:fs/promises';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { captureRunnerPath, checkPython, checkSandbox, ensureSandbox, cleanupRuntime, resolveTool, runtimeEnvironment, SandboxUnavailableError, scanCredentials, setupRuntime, writeRuntimeLauncher } from '../src/runtime.ts';
import { runProcess } from '../src/process.ts';
import { testDirectory, preserveEnvironment } from './fixtures.ts';

test('tool discovery preserves the selected PATH launcher spelling', async (t) => {
  preserveEnvironment(t);
  const root = await testDirectory(t);
  const bin = join(root, 'custom-tools');
  await mkdir(bin);
  const npm = join(root, 'npm-cli.js');
  const python = join(bin, 'python3');
  await writeFile(npm, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await writeFile(python, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await symlink(npm, join(bin, 'npm'));
  process.env.PATH = bin;
  assert.equal(await resolveTool('npm'), join(bin, 'npm'));
  assert.equal(await resolveTool('python3'), python);
  process.env.PATH = relative(process.cwd(), bin);
  assert.equal(await realpath(await resolveTool('npm')), await realpath(npm));
  assert.equal(await realpath(await resolveTool('python3')), python);
  await writeFile(join(root, 'python3'), '#!/bin/sh\nprintf original-workspace\n', {mode:0o755});
  const captured = captureRunnerPath(':custom-tools:', root);
  assert.equal(captured, `${root}:${bin}:${root}`);
  assert.equal(await resolveTool('python3', captured), join(root, 'python3'));
  const elsewhere = join(root, 'elsewhere');
  await mkdir(elsewhere);
  const selected = await runProcess('/bin/sh', ['-c', 'python3'], {cwd:elsewhere, env:{PATH:captured}});
  assert.equal(selected.stdout, 'original-workspace');
  await rm(join(bin, 'npm'));
  await rm(python);
  await assert.rejects(resolveTool('npm'), /npm/);
  await assert.rejects(resolveTool('python3'), /python3/);
});

test('runtime installation accepts npm shell shims and uses the Action Node executable', async (t) => {
  preserveEnvironment(t);
  const root = await testDirectory(t);
  const python = await resolveTool('python3');
  const bin = join(root, 'tools');
  const repository = join(root, 'checkout');
  await mkdir(repository);
  await mkdir(bin);
  await symlink(python, join(bin, 'python3'));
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
  process.env.PATH = `${relative(process.cwd(), bin)}:`;
  process.env.RUNNER_TRACKING_ID = 'synthetic-first-job';
  const libraryPath = (process.env.LD_LIBRARY_PATH === undefined ? '' : process.env.LD_LIBRARY_PATH + ':') + '/synthetic-first-library';
  process.env.LD_LIBRARY_PATH = libraryPath;
  const captured = captureRunnerPath();
  const runtime = await setupRuntime({actionRoot:fileURLToPath(new URL('../', import.meta.url)), tempRoot:root, repository, provider:'openrouter', model:'example/model'});
  const invocation = JSON.parse(await readFile(join(runtime.root, 'install', 'npm-invocation.json'), 'utf8'));
  assert.equal(invocation.nodePath, process.execPath);
  assert.equal(invocation.cwd, join(runtime.root, 'install'));
  assert.equal(invocation.args[0], 'ci');
  assert.ok(invocation.args.includes('--ignore-scripts'));
  assert.ok(invocation.args.includes('--include=optional'));
  assert.ok(invocation.args.includes('--registry=https://registry.npmjs.org/'));
  assert.equal(invocation.env.PATH, `${join(runtime.root, 'bin')}:${captured}`);
  assert.equal(invocation.env.RUNNER_TRACKING_ID, 'synthetic-first-job');
  assert.equal(invocation.env.LD_LIBRARY_PATH, libraryPath);
  assert.equal(invocation.env.OPENAI_API_KEY, undefined);
  assert.equal(invocation.env.ACTIONS_RUNTIME_TOKEN, undefined);
  const credentials = scanCredentials('openai', {OPENAI_API_KEY:'synthetic-scan-key'});
  assert.equal(runtime.env(credentials).PYTHON, 'python3');
  assert.equal(runtime.env(credentials).CODEX_MCP_NODE_PATH, join(runtime.root, 'bin', 'node'));
  const sandboxInvocation = JSON.parse(await readFile(join(repository, 'sandbox-invocation.json'), 'utf8'));
  assert.equal(sandboxInvocation.command.command, join(runtime.root, 'probe-home', 'synthetic-codex'));
  assert.equal(sandboxInvocation.env.CODEX_HOME, join(runtime.root, 'probe-home'));
  assert.deepEqual(JSON.parse(sandboxInvocation.env.PROBE_CONFIG), {overrides:['analytics.enabled=false'], model:'example/model', provider:'openrouter'});
  assert.equal(sandboxInvocation.env.PATH, invocation.env.PATH);
  assert.equal(sandboxInvocation.env.OPENAI_API_KEY, undefined);
  assert.equal(sandboxInvocation.env.ACTIONS_RUNTIME_TOKEN, undefined);
  process.env.RUNNER_TRACKING_ID = 'synthetic-later-job';
  process.env.LD_LIBRARY_PATH = '/synthetic-later-library';
  assert.equal(runtime.env(credentials).RUNNER_TRACKING_ID, 'synthetic-first-job');
  assert.equal(runtime.env(credentials).LD_LIBRARY_PATH, libraryPath);
  const child = await runProcess(join(runtime.root, 'bin', 'node'), ['-e', 'console.log(process.env.RUNNER_TRACKING_ID)'],
    {cwd:root, env:{...runtime.env(credentials), RUNNER_TRACKING_ID:undefined}});
  assert.equal(child.exitCode, 0, child.stderr);
  assert.equal(child.stdout.trim(), 'synthetic-first-job');
  await cleanupRuntime(runtime.root, root);
});

test('runtime installation opts into validated runner npm configuration without exposing it to scans',
  {skip:process.platform !== 'linux' || process.arch !== 'x64'}, async t => {
  preserveEnvironment(t);
  const root = await testDirectory(t);
  const python = await resolveTool('python3');
  const bin = join(root, 'tools');
  const repository = join(root, 'checkout');
  const userConfig = join(root, 'runner-auth.npmrc');
  const extraCaCerts = join(root, 'runner-ca.pem');
  await mkdir(bin); await mkdir(repository);
  await symlink(python, join(bin, 'python3'));
  await writeFile(userConfig, 'registry=https://registry.example.invalid/\n//registry.example.invalid/:_authToken=synthetic-install-token\n', {mode:0o600});
  await writeFile(extraCaCerts, 'synthetic runner CA certificate\n', {mode:0o600});
  await writeFile(join(bin, 'npm'), `#!${process.execPath}
    const fs = require('node:fs'); const path = require('node:path');
    const args = process.argv.slice(2);
    fs.writeFileSync(path.join(${JSON.stringify(root)}, 'npm-invocation.json'), JSON.stringify({args, env:process.env}));
    if (!process.env.NPM_CONFIG_USERCONFIG && !process.env.NODE_EXTRA_CA_CERTS) {
      console.error('npm error synthetic registry configuration unavailable');
      process.exit(43);
    }
    const packageRoot = path.join('node_modules', '@openai', 'codex-security');
    fs.mkdirSync(path.join(packageRoot, 'bin'), {recursive:true});
    fs.writeFileSync(path.join(packageRoot, 'bin', 'codex-security.mjs'), '// fixture');
  `, {mode:0o755});
  process.env.PATH = bin;
  process.env.NPM_TOKEN = 'unrelated-ambient-npm-token';
  process.env.GITHUB_TOKEN = 'unrelated-ambient-github-token';
  const actionRoot = fileURLToPath(new URL('../', import.meta.url));
  const baseOptions = {actionRoot, tempRoot:root, repository, provider:'openai' as const, model:''};
  const logs: string[] = [];
  await assert.rejects(setupRuntime({...baseOptions, log:line => logs.push(line)}), error =>
    error instanceof Error && error.message.includes('synthetic registry configuration unavailable'));
  assert.ok(logs.some(line => line.includes('synthetic registry configuration unavailable')));
  assert.ok(!logs.join('\n').includes('synthetic-install-token'));
  const isolated = JSON.parse(await readFile(join(root, 'npm-invocation.json'), 'utf8'));
  assert.ok(isolated.args.includes('--registry=https://registry.npmjs.org/'));
  assert.equal(isolated.env.NPM_CONFIG_USERCONFIG, undefined);
  assert.equal(isolated.env.NODE_EXTRA_CA_CERTS, undefined);
  assert.equal(isolated.env.NPM_TOKEN, undefined);
  assert.equal(isolated.env.GITHUB_TOKEN, undefined);
  assert.deepEqual(fs.readdirSync(root).filter(name => name.startsWith('codex-security-runtime-')), []);

  for (const runnerNpmConfig of [{userConfig}, {extraCaCerts}, {userConfig, extraCaCerts}]) {
    const runtime = await setupRuntime({...baseOptions, runnerNpmConfig});
    const invocation = JSON.parse(await readFile(join(root, 'npm-invocation.json'), 'utf8'));
    const selectedConfig = runnerNpmConfig.userConfig ?? join(runtime.root, 'npm-user.conf');
    assert.ok(invocation.args.includes(`--userconfig=${selectedConfig}`));
    assert.equal(invocation.args.includes('--registry=https://registry.npmjs.org/'), !runnerNpmConfig.userConfig);
    assert.ok(invocation.args.includes('--ignore-scripts'));
    assert.equal(invocation.env.NPM_CONFIG_USERCONFIG, runnerNpmConfig.userConfig);
    assert.equal(invocation.env.NODE_EXTRA_CA_CERTS, runnerNpmConfig.extraCaCerts);
    assert.equal(invocation.env.NPM_TOKEN, undefined);
    assert.equal(invocation.env.GITHUB_TOKEN, undefined);
    const scan = runtime.env(scanCredentials('openai', {OPENAI_API_KEY:'synthetic-scan-key'}));
    assert.equal(scan.NPM_CONFIG_USERCONFIG, undefined);
    assert.equal(scan.NODE_EXTRA_CA_CERTS, undefined);
    await cleanupRuntime(runtime.root, root);
  }
});

test('runner npm configuration rejects invalid paths without disclosing their values',
  {skip:process.platform !== 'linux' || process.arch !== 'x64'}, async t => {
  const root = await testDirectory(t);
  const cases = [
    ['NPM_CONFIG_USERCONFIG', {userConfig:join(root, 'missing-secret-named-config')}],
    ['NODE_EXTRA_CA_CERTS', {extraCaCerts:'relative-secret-ca.pem'}],
    ['NODE_EXTRA_CA_CERTS', {extraCaCerts:root}],
  ] as const;
  for (const [name, runnerNpmConfig] of cases) {
    await assert.rejects(setupRuntime({
      actionRoot:fileURLToPath(new URL('../', import.meta.url)), tempRoot:root, repository:root,
      provider:'openai', model:'', runnerNpmConfig,
    }), error => error instanceof Error
      && new RegExp(`${name} must be an absolute path to a regular file`).test(error.message)
      && !error.message.includes(Object.values(runnerNpmConfig)[0]));
  }
  assert.deepEqual(fs.readdirSync(root).filter(name => name.startsWith('codex-security-runtime-')), []);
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

test('private Python launcher restores loader settings and preserves virtualenv and literal arguments', async t => {
  const root = await testDirectory(t);
  const venv = join(root, "venv 'quoted' $literal");
  execFileSync(await resolveTool('python3'), ['-m', 'venv', '--without-pip', venv], {stdio:['ignore','pipe','pipe']});
  await mkdir(join(root, 'bin'));
  const launcher = join(root, 'bin', 'python3');
  const libraryPath = (process.env.LD_LIBRARY_PATH === undefined ? '' : process.env.LD_LIBRARY_PATH + ':') + "/synthetic/libs 'quoted' $literal;\nnext";
  const python = await resolveTool('python3', captureRunnerPath(relative(root, join(venv, 'bin')), root));
  await writeRuntimeLauncher(launcher, python, 'LD_LIBRARY_PATH', libraryPath);
  const env = runtimeEnvironment({root, home:root, codexHome:root, stateDirectory:root, runnerLibraryPath:libraryPath});
  const arguments_ = ["literal 'quotes'", '$literal; argument', '--option', '', 'two\nlines'];
  await writeFile(join(root, 'sqlite3.py'), 'raise ImportError("checkout module must not be loaded")');
  await checkPython(python, root, env);
  for (const loader of [undefined, '/another-library']) {
    const result = await runProcess(launcher, ['-I', '-c',
      'import json,os,sys; print(json.dumps(dict(prefix=sys.prefix,loader=os.environ.get("LD_LIBRARY_PATH"),args=sys.argv[1:])))',
      ...arguments_], {cwd:root, env:{...env, LD_LIBRARY_PATH:loader}});
    assert.equal(result.exitCode, 0, result.stderr);
    assert.deepEqual(JSON.parse(result.stdout), {prefix:venv, loader:libraryPath, args:arguments_});
  }
});

test('private Node launchers restore per-scan runner tracking and preserve literal arguments', async t => {
  const root = await testDirectory(t);
  const arguments_ = ["literal 'quotes'", '$literal; argument', '--option', '', 'two\nlines'];
  const markers = ["synthetic-first 'quoted' $literal;\njob", 'synthetic-second-job'];
  const launchers = await Promise.all(markers.map(async (marker, index) => {
    const launcher = join(root, `node-${index}`);
    await writeRuntimeLauncher(launcher, process.execPath, 'RUNNER_TRACKING_ID', marker);
    return launcher;
  }));
  for (const tracking of [undefined, 'synthetic-other-job']) {
    const results = await Promise.all(launchers.map(launcher => runProcess(launcher, ['-e',
      `const child = require('node:child_process').execFileSync(process.execPath, ['-e', 'process.stdout.write(process.env.RUNNER_TRACKING_ID)'], {encoding:'utf8'});
       console.log(JSON.stringify({node:process.execPath,tracking:process.env.RUNNER_TRACKING_ID,child,args:process.argv.slice(1)}))`,
      '--', ...arguments_], {cwd:root, env:{RUNNER_TRACKING_ID:tracking}})));
    for (const [index, result] of results.entries()) {
      assert.equal(result.exitCode, 0, result.stderr);
      assert.deepEqual(JSON.parse(result.stdout), {node:process.execPath, tracking:markers[index], child:markers[index], args:arguments_});
    }
  }
});

test('Python preflight requires 3.11, sqlite3 and tomllib', async t => {
  const root = await testDirectory(t);
  const python = join(root, 'probe-python');
  const env = {PATH:process.env.PATH, LD_LIBRARY_PATH:process.env.LD_LIBRARY_PATH};
  // Execute the actual preflight under each simulated interpreter constraint.
  await writeFile(python, `#!/usr/bin/env python3
import os, sys
sys.version_info = (3, int(os.getenv("MINOR", "11")))
if "MISSING" in os.environ:
    sys.modules[os.environ["MISSING"]] = None
exec(sys.argv[-1])
`, {mode:0o755});
  await checkPython(python, root, env);
  for (const constraint of [{MINOR:'10'}, {MISSING:'sqlite3'}, {MISSING:'tomllib'}]) {
    await assert.rejects(checkPython(python, root, {...env, ...constraint}), /actions\/setup-python/);
  }
});

const paths = {root:'/private', home:'/private/home', codexHome:'/private/codex', stateDirectory:'/private/state'};

test('installer and scanner exclude inherited credentials and unsafe configuration', t => {
  const untrusted = ['INPUT_GITHUB_TOKEN','GITHUB_TOKEN','ACTIONS_RUNTIME_TOKEN','GITHUB_OUTPUT','NODE_OPTIONS',
    'PYTHONPATH','NPM_CONFIG_REGISTRY','NPM_CONFIG_USERCONFIG','NODE_EXTRA_CA_CERTS','AWS_SECRET_ACCESS_KEY','CODEX_CLI_PATH','CODEX_MCP_NODE_PATH','OPENAI_BASE_URL','HTTPS_PROXY'];
  preserveEnvironment(t);
  for (const name of untrusted) process.env[name] = 'untrusted';
  process.env.OPENAI_API_KEY = 'untrusted';
  const install = runtimeEnvironment(paths);
  const scan = runtimeEnvironment(paths, scanCredentials('openai', {OPENAI_API_KEY:'scan-only-key'}));
  for (const name of untrusted) {
    assert.equal(install[name], undefined, name);
    assert.equal(scan[name], undefined, name);
  }
  assert.equal(install.OPENAI_API_KEY, undefined);
  assert.equal(scan.OPENAI_API_KEY, 'scan-only-key');
  assert.equal(scan.PYTHONSAFEPATH, '1');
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
  assert.equal(second.CODEX_MCP_NODE_PATH, undefined);
  assert.equal(first.LD_LIBRARY_PATH, '');
  assert.equal(second.LD_LIBRARY_PATH, undefined);
});

test('each provider sees only its own credentials captured before the caller changed them', () => {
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
  const install = runtimeEnvironment(paths);
  assert.equal(install.HOME, paths.home);
  assert.equal(install.CODEX_HOME, paths.codexHome);
  for (const name of Object.keys(source)) assert.equal(install[name], undefined, name);
  for (const [credentials, expected] of cases) {
    const env = runtimeEnvironment(paths, credentials);
    const forwarded = Object.entries(env).filter(([name]) => name in source || name.startsWith('AWS_'));
    assert.deepEqual(Object.fromEntries(forwarded), expected);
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
