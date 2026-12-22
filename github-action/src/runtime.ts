import { which } from '@actions/io';
import fs from 'node:fs';
import { chmod, copyFile, lstat, mkdir, mkdtemp, readFile, realpath, symlink, writeFile } from 'node:fs/promises';
import { delimiter, isAbsolute, join, resolve, sep } from 'node:path';
import { runProcess, safeLogLines, type ProcessOptions } from './process.ts';
import { cleanupRuntime, MARKER, ROOT_PREFIX } from './runtime-cleanup.ts';
export { cleanupRuntime } from './runtime-cleanup.ts';
import runtimeManifest from '../runtime/package.json' with { type: 'json' };

export const SUPPORTED_CLI_VERSION = runtimeManifest.dependencies['@openai/codex-security'];
const REGISTRY = 'https://registry.npmjs.org/';

const AWS_ENVIRONMENT_VARIABLES = [
  'AWS_BEARER_TOKEN_BEDROCK', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
  'AWS_REGION', 'AWS_DEFAULT_REGION', 'AWS_PROFILE', 'AWS_CONFIG_FILE', 'AWS_SHARED_CREDENTIALS_FILE',
  'AWS_ROLE_ARN', 'AWS_ROLE_SESSION_NAME', 'AWS_WEB_IDENTITY_TOKEN_FILE',
  'AWS_CONTAINER_CREDENTIALS_RELATIVE_URI', 'AWS_CONTAINER_CREDENTIALS_FULL_URI',
  'AWS_CONTAINER_AUTHORIZATION_TOKEN', 'AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE',
] as const;

export const API_KEY_ENVIRONMENT_VARIABLES = {
  openai: 'OPENAI_API_KEY', openrouter: 'OPENROUTER_API_KEY', fireworks: 'FIREWORKS_API_KEY',
} as const;

export type ScanCredentials = {provider: keyof typeof API_KEY_ENVIRONMENT_VARIABLES; apiKey: string}
  | {provider: 'amazon-bedrock'; environment: NodeJS.ProcessEnv};

/** Capture only the selected provider's credentials before asynchronous setup. */
export function scanCredentials(provider: ScanCredentials['provider'], source: NodeJS.ProcessEnv): ScanCredentials {
  if (provider !== 'amazon-bedrock') return {provider,
    apiKey: source[API_KEY_ENVIRONMENT_VARIABLES[provider]] || (provider === 'openai' ? source.CODEX_API_KEY : undefined) || ''};
  const environment: NodeJS.ProcessEnv = {};
  for (const name of AWS_ENVIRONMENT_VARIABLES) if (source[name] !== undefined) environment[name] = source[name];
  return {provider, environment};
}

export interface RuntimeOptions extends Pick<ProcessOptions, 'log'> {
  actionRoot: string;
  tempRoot: string;
  repository: string;
  provider: ScanCredentials['provider'];
  model: string;
  useRunnerNpmConfig?: boolean;
}
export interface Runtime {
  nodePath: string;
  cliPath: string;
  root: string;
  home: string;
  codexHome: string;
  stateDirectory: string;
  resultsDirectory: string;
  runnerPath?: string;
  runnerTrackingId?: string;
  runnerLibraryPath?: string;
  legacyPython?: boolean;
}

/** Deliberately construct a new environment: never copy process.env. */
export function runtimeEnvironment(paths: Pick<Runtime, 'root' | 'home' | 'codexHome' | 'stateDirectory' | 'runnerPath' | 'runnerTrackingId' | 'runnerLibraryPath' | 'legacyPython'>, credentials?: ScanCredentials): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: `${join(paths.root, 'bin')}:${paths.runnerPath ?? '/usr/bin:/bin'}`,
    HOME: paths.home, CODEX_HOME: paths.codexHome,
    CODEX_SECURITY_STATE_DIR: paths.stateDirectory,
    TMPDIR: join(paths.root, 'tmp'), TMP: join(paths.root, 'tmp'), TEMP: join(paths.root, 'tmp'),
    XDG_CONFIG_HOME: join(paths.home, '.config'), XDG_CACHE_HOME: join(paths.home, '.cache'),
    CI: 'true', NO_COLOR: '1', TERM: 'dumb', LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8',
    CODEX_SECURITY_NO_UPDATE_NOTICE: '1', NO_UPDATE_NOTIFIER: '1',
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_COUNT: '4',
    GIT_CONFIG_KEY_0: 'credential.helper', GIT_CONFIG_VALUE_0: '',
    GIT_CONFIG_KEY_1: 'core.hooksPath', GIT_CONFIG_VALUE_1: '/dev/null',
    GIT_CONFIG_KEY_2: 'core.fsmonitor', GIT_CONFIG_VALUE_2: 'false',
    GIT_CONFIG_KEY_3: 'core.askPass', GIT_CONFIG_VALUE_3: '/bin/false',
  };
  if (paths.runnerTrackingId !== undefined) {
    env.RUNNER_TRACKING_ID = paths.runnerTrackingId;
    env.CODEX_MCP_NODE_PATH = join(paths.root, 'bin', 'node');
  }
  if (paths.runnerLibraryPath !== undefined) env.LD_LIBRARY_PATH = paths.runnerLibraryPath;
  if (paths.legacyPython) Object.assign(env, {
    PYTHON: 'python3', PYTHONNOUSERSITE: '1', PYTHONSAFEPATH: '1', PYTHONUTF8: '1',
  });
  if (credentials?.provider === 'amazon-bedrock') {
    Object.assign(env, credentials.environment);
  } else if (credentials) {
    const { apiKey } = credentials;
    const name = API_KEY_ENVIRONMENT_VARIABLES[credentials.provider];
    if (!apiKey || /[\r\n\u0000]/.test(apiKey)) throw new Error(`${name} must be a nonempty single-line value.`);
    env[name] = apiKey;
  }
  return env;
}

async function regularFile(path: string): Promise<string> {
  const target = await realpath(path);
  const info = await lstat(target);
  if (!info.isFile()) throw new Error('Runtime prerequisite must be a regular file.');
  return target;
}

function inCheckout(path: string, repository: string): boolean {
  return path === repository || path.startsWith(join(repository, sep));
}

async function runnerConfigurationFile(name: 'NPM_CONFIG_USERCONFIG' | 'NODE_EXTRA_CA_CERTS', options: RuntimeOptions) {
  const path = process.env[name];
  if (!options.useRunnerNpmConfig || path === undefined) return undefined;
  if (!isAbsolute(path)) throw new Error(`${name} must be an absolute path.`);
  const file = await regularFile(path);
  if (inCheckout(resolve(path), options.repository) || inCheckout(file, options.repository))
    throw new Error(`${name} must be outside the checkout.`);
  // npm silently falls back to its default registry for an unreadable user config.
  await fs.promises.access(file, fs.constants.R_OK);
  return file;
}

/** Anchor PATH lookup before installer, scanner, or worker cwd changes. */
export function captureRunnerPath(value = process.env.PATH ?? '/usr/bin:/bin', cwd = process.cwd(), repository?: string): string {
  const directories = value.split(delimiter).map(entry => resolve(cwd, entry));
  if (!repository) return directories.join(delimiter);
  // Keep runner launcher spellings across all children.
  const runner = directories.filter(directory => {
    if (inCheckout(directory, repository)) return false;
    return ![directory, join(directory, 'npm'), join(directory, 'node')].some(path =>
      fs.existsSync(path) && inCheckout(fs.realpathSync.native(path), repository));
  });
  if (!runner.length) throw new Error('Runner PATH must include tools outside the repository.');
  return runner.join(delimiter);
}

/** Discover the same launcher that the captured child PATH will select. */
export async function resolveNpm(runnerPath = captureRunnerPath()): Promise<string> {
  for (const directory of runnerPath.split(delimiter)) {
    const executable = await which(join(directory, 'npm'));
    if (executable) return executable;
  }
  throw new Error('Unable to locate npm on the runner PATH.');
}

// Carry only the pinned SDK's SandboxUnavailableError across the probe process.
const SANDBOX_UNAVAILABLE_EXIT = 75;
export class SandboxUnavailableError extends Error {}

export async function ensureSandbox(options: Pick<ProcessOptions, 'cwd' | 'env' | 'log'> & {
  runnerEnvironment?: string;
  imageOS?: string;
}, probe: () => Promise<void>, execute = runProcess): Promise<void> {
  let initialError: SandboxUnavailableError;
  try { await probe(); return; }
  catch (error) {
    // Docker job containers inherit the host image labels but own their setup.
    if (!(error instanceof SandboxUnavailableError) || options.runnerEnvironment !== 'github-hosted' || options.imageOS !== 'ubuntu24' || fs.existsSync('/.dockerenv')) throw error;
    initialError = error;
  }
  const sudo = '/usr/bin/sudo';
  for (const args of [
    ['-n', '/usr/bin/apt-get', 'update'],
    // Defer only the hosted image's problematic PHP restart during this install.
    ['-n', '/bin/sh', '-eu', '-c', String.raw`
      if [ -d /etc/needrestart/conf.d ]; then
        override=$(/usr/bin/mktemp /etc/needrestart/conf.d/codex-security-XXXXXX.conf)
        trap '/usr/bin/rm -f "$override"' EXIT
        trap 'exit 1' HUP INT TERM
        printf '%s\n' '$nrconf{override_rc}{qr(^php8\.3-fpm\.service$)} = 0;' > "$override"
      fi
      /usr/bin/apt-get install --yes bubblewrap apparmor-profiles
    `],
    ['-n', '/usr/sbin/apparmor_parser', '-r', '/usr/share/apparmor/extra-profiles/bwrap-userns-restrict'],
  ]) {
    const result = await execute(sudo, args, options);
    for (const line of safeLogLines(result.stdout)) {
      try { options.log?.(line); }
      catch { /* Optional diagnostics must not interrupt sandbox preparation. */ }
    }
    if (result.exitCode !== 0 || result.signal || result.interrupted || result.timedOut) {
      const details = safeLogLines([result.stderr, result.stdout].join('\n')).join('\n');
      throw new Error(`Ubuntu sandbox setup failed: sudo ${args.join(' ')} (exit ${result.exitCode}).\n${details}\nOriginal sandbox preflight: ${initialError.message}`, {cause: initialError});
    }
  }
  await probe();
}

export async function checkSandbox(nodePath: string, cliPath: string, options: Pick<RuntimeOptions, 'repository' | 'provider' | 'model'>, env: NodeJS.ProcessEnv): Promise<void> {
  // Reuse the shipped SDK's executable selection and sandbox probe. No model calls.
  const result = await runProcess(nodePath, ['--input-type=module', '--eval', `
    import { pathToFileURL } from 'node:url';
    import { dirname, join } from 'node:path';
    const [cli, provider, model] = process.argv.slice(1);
    const fromCli = file => import(pathToFileURL(join(dirname(cli), '../dist', file)).href);
    const { parseCodexOverrides } = await fromCli('cli.js');
    const { scanRuntimeCodexConfig } = await fromCli('api.js');
    const { writeCodexConfig } = await fromCli('config.js');
    const runtime = await fromCli('runtime.js');
    const config = parseCodexOverrides(['analytics.enabled=false'], model || undefined, undefined, provider);
    await writeCodexConfig(join(process.env.CODEX_HOME, 'config.toml'), scanRuntimeCodexConfig(config, process.env.CODEX_HOME));
    const command = runtime.resolveCodexCommand(process.env);
    try { await runtime.probeCodexSandbox(command, process.env); }
    catch (error) {
      const { SandboxUnavailableError } = await fromCli('errors.js');
      if (!(error instanceof SandboxUnavailableError)) throw error;
      console.error(error);
      // The feature list loads the native configuration without starting Bubblewrap.
      const config = await runtime.runCodexCommand(command, ['features', 'list'], process.env,
        undefined, AbortSignal.timeout(10_000));
      if (!config.success) {
        console.error('Codex configuration check failed (exit ' + config.exitCode + ').');
        if (config.stdout) console.error(config.stdout);
        if (config.stderr) console.error(config.stderr);
      }
      process.exitCode = config.success ? ${SANDBOX_UNAVAILABLE_EXIT} : 1;
    }
  `, cliPath, options.provider, options.model], {cwd: options.repository, env});
  const detail = result.stderr || result.stdout;
  if (result.interrupted || result.signal || result.timedOut)
    throw new Error(`Codex Security sandbox preflight ${result.timedOut ? 'timed out' : 'was interrupted'}. ${detail}`);
  if (result.exitCode !== 0) {
    const message = `Codex Security sandbox preflight failed. ${detail}`;
    if (result.exitCode === SANDBOX_UNAVAILABLE_EXIT) throw new SandboxUnavailableError(message);
    throw new Error(message);
  }
}

/** Restore runner settings after Codex clears an MCP child's environment. */
async function writeLauncher(path: string, executable: string, name: 'RUNNER_TRACKING_ID' | 'LD_LIBRARY_PATH', value?: string): Promise<void> {
  const quote = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'";
  const setting = value === undefined ? '' : `export ${name}=${quote(value)}\n`;
  await writeFile(path, `#!/bin/sh\n${setting}exec ${quote(executable)} "$@"\n`, { mode: 0o700, flag: 'wx' });
}

export function writeNodeLauncher(path: string, trackingId: string) {
  return writeLauncher(path, process.execPath, 'RUNNER_TRACKING_ID', trackingId);
}

// Release packaging replaces the development lock with a verified CLI.
// Inspect the installed plugin so a Node-only candidate never probes Python.
export async function prepareLegacyCli(cliPackage: string, repository: string,
  paths: {root: string; runnerPath: string; runnerLibraryPath?: string}, env: NodeJS.ProcessEnv) {
  if (!fs.existsSync(join(cliPackage, '_bundled_plugin/scripts/workbench_db.py'))) return false;
  for (const directory of paths.runnerPath.split(delimiter)) {
    const python = await which(join(directory, 'python3'));
    if (!python || inCheckout(await realpath(python), repository)) continue;
    const launcher = join(paths.root, 'bin', 'python3');
    await writeLauncher(launcher, python, 'LD_LIBRARY_PATH', paths.runnerLibraryPath);
    const result = await runProcess(launcher, ['-I', '-c', 'import sqlite3, tomllib'], {cwd: paths.root, env, timeoutMs: 10_000});
    if (result.exitCode === 0 && !result.timedOut && !result.interrupted && !result.signal) return true;
    break;
  }
  throw new Error('This pinned CLI needs Python 3.11 or later with sqlite3 and tomllib. Use actions/setup-python to select a compatible interpreter.');
}

export async function setupRuntime(options: RuntimeOptions): Promise<Runtime> {
  if (process.platform !== 'linux' || process.arch !== 'x64') throw new Error('Codex Security Action currently supports Linux x64 runners only.');
  if (!process.versions.node.startsWith('24.')) throw new Error('Codex Security Action requires the Node 24 GitHub Actions runtime.');
  if (!isAbsolute(options.actionRoot) || !isAbsolute(options.tempRoot)) throw new Error('Action and temporary roots must be absolute.');
  const runnerPath = captureRunnerPath(process.env.PATH, process.cwd(), options.repository);
  const runnerTrackingId = process.env.RUNNER_TRACKING_ID;
  const runnerLibraryPath = process.env.LD_LIBRARY_PATH;
  const tempRoot = await realpath(options.tempRoot);
  const actionRoot = await realpath(options.actionRoot);
  const npmPath = await resolveNpm(runnerPath);
  const nodePath = process.execPath;
  const root = await mkdtemp(join(tempRoot, ROOT_PREFIX));
  await chmod(root, 0o700);
  await writeFile(join(root, MARKER), 'codex-security-action-v1\n', { mode: 0o600, flag: 'wx' });
  const home = join(root, 'home');
  const codexHome = join(root, 'codex-home');
  const stateDirectory = join(root, 'state');
  const paths = { root, home, codexHome, stateDirectory, runnerPath,
    ...(runnerTrackingId !== undefined && {runnerTrackingId}),
    ...(runnerLibraryPath !== undefined && {runnerLibraryPath}) };
  try {
    for (const dir of [home, codexHome, stateDirectory, join(root, 'tmp'), join(root, 'bin'), join(root, 'install')]) await mkdir(dir, { mode: 0o700 });
    if (runnerTrackingId === undefined) await symlink(nodePath, join(root, 'bin', 'node'));
    else await writeNodeLauncher(join(root, 'bin', 'node'), runnerTrackingId);
    const env = runtimeEnvironment(paths);
    const source = join(actionRoot, 'runtime');
    const lockPath = await regularFile(join(source, 'package-lock.json'));
    const packagePath = await regularFile(join(source, 'package.json'));
    if (!lockPath.startsWith(source + sep) || !packagePath.startsWith(source + sep)) throw new Error('Runtime manifests must remain within the action package.');
    const lockBytes = await readFile(lockPath, 'utf8');
    const destination = join(root, 'install');
    await copyFile(packagePath, join(destination, 'package.json'));
    await writeFile(join(destination, 'package-lock.json'), lockBytes, { mode: 0o600, flag: 'wx' });
    const userConfig = await runnerConfigurationFile('NPM_CONFIG_USERCONFIG', options);
    const caCerts = await runnerConfigurationFile('NODE_EXTRA_CA_CERTS', options);
    const globalConfig = join(root, 'npm-global.conf');
    await writeFile(globalConfig, '', { mode: 0o600, flag: 'wx' });
    const args = ['ci', '--ignore-scripts', '--include=optional', '--no-audit', '--no-fund', '--loglevel=error',
      `--userconfig=${userConfig ?? '/dev/null'}`, `--globalconfig=${globalConfig}`, `--cache=${join(root, 'npm-cache')}`];
    if (!userConfig) args.push(`--registry=${REGISTRY}`);
    const diagnostics = options.log ? {log: options.log} : {};
    const install = await runProcess(npmPath, args, {
      cwd: destination, env: {...env, NODE_EXTRA_CA_CERTS: caCerts}, timeoutMs: 10 * 60 * 1000, ...diagnostics,
    });
    if (install.exitCode !== 0 || install.timedOut || install.interrupted) {
      // npm can write lockfile diagnostics to stdout.
      const details = safeLogLines([install.stderr, install.stdout].join('\n')).join('\n');
      throw new Error(`Integrity-locked CLI installation failed (exit ${install.exitCode}${install.timedOut ? ', timed out' : ''}${install.interrupted ? ', interrupted' : ''}).\n${details}`);
    }
    const cliPackage = join(destination, 'node_modules', '@openai', 'codex-security');
    const cliPath = await regularFile(join(cliPackage, 'bin', 'codex-security.mjs'));
    const legacyPython = await prepareLegacyCli(cliPackage, options.repository, paths, env);
    // parseInputs supplies the OpenAI default. The CLI reports missing external-provider models.
    if (options.model) {
      const {RUNNER_ENVIRONMENT: runnerEnvironment, ImageOS: imageOS} = process.env;
      // Codex excludes executables under its working directory during sandbox startup.
      await ensureSandbox({cwd: root, env, ...diagnostics,
        ...(runnerEnvironment !== undefined && {runnerEnvironment}), ...(imageOS !== undefined && {imageOS})},
        () => checkSandbox(nodePath, cliPath, options, {...env, CODEX_HOME: join(root, 'probe-home')}));
      try { options.log?.('Codex sandbox probe succeeded without model calls.'); }
      catch { /* Optional progress must not interrupt runtime preparation. */ }
    }
    // Private reports deliberately live outside the disposable credentials/runtime
    // root so downstream upload-sarif remains usable after the post action.
    const resultsDirectory = await mkdtemp(join(tempRoot, 'codex-security-reports-'));
    await chmod(resultsDirectory, 0o700);
    return { ...paths, nodePath, cliPath, resultsDirectory, legacyPython };
  } catch (error) {
    await cleanupRuntime(root, tempRoot);
    throw error;
  }
}
