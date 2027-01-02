import { isUtf8 } from 'node:buffer';
import { lstat, realpath } from 'node:fs/promises';
import { resolve, relative, sep, isAbsolute } from 'node:path';
import { runProcess, safeLogLines, type ProcessResult } from './process.ts';
import { isRecord } from './json.ts';
import type { Inputs } from './inputs.ts';
import { parseGitRemote } from '../../sdk/typescript/src/git-remote.ts';

export interface EventContext {
  eventName: string;
  repository: string;
  sha: string;
  ref: string;
  serverUrl: string;
  payload: Record<string, unknown>;
}
export interface Target {
  repository: string;
  scannedSha: string;
  analysisRef: string;
  publishable: boolean;
  emptyDiff: boolean;
  diffBase?: string;
}
const SHA = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
export function validateEvent(event: EventContext) {
  if (!['pull_request','schedule','workflow_dispatch','push'].includes(event.eventName))
    throw new Error(`Unsupported event: ${event.eventName}. Use pull_request, schedule, workflow_dispatch, or push. Privileged PR source-scanning triggers are not supported.`);
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(event.repository)) throw new Error('GITHUB_REPOSITORY is invalid.');
  if (!/^https:\/\/(?:github\.com|[a-z0-9-]+\.ghe\.com)$/.test(event.serverUrl))
    throw new Error('This release supports GitHub.com and GitHub Enterprise Cloud on *.ghe.com. GitHub Enterprise Server is unsupported.');
  if (event.eventName === 'pull_request') {
    const pr = event.payload.pull_request;
    if (!isRecord(pr) || !isRecord(pr.head) || !isRecord(pr.base) ||
        !isRecord(pr.head.repo) || pr.head.repo.full_name !== event.repository ||
        !isRecord(pr.base.repo) || pr.base.repo.full_name !== event.repository)
      throw new Error('Fork PR scans are not supported. Use a dedicated trusted workflow; do not switch to pull_request_target to expose secrets.');
    const number = pr.number ?? event.payload.number;
    if (typeof pr.head.sha !== 'string' || !SHA.test(pr.head.sha) || typeof pr.base.sha !== 'string' ||
        !SHA.test(pr.base.sha) || typeof number !== 'number' || !Number.isSafeInteger(number) || number < 1)
      throw new Error('Pull request context does not identify valid immutable revisions.');
    return {head: pr.head.sha, base: pr.base.sha, number};
  }
  return undefined;
}
// Command-scope settings override local configuration for the Action and scan.
export const isolatedGit = {
  GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0',
  GIT_CONFIG_COUNT: '4',
  GIT_CONFIG_KEY_0: 'credential.helper', GIT_CONFIG_VALUE_0: '',
  GIT_CONFIG_KEY_1: 'core.hooksPath', GIT_CONFIG_VALUE_1: '/dev/null',
  GIT_CONFIG_KEY_2: 'core.fsmonitor', GIT_CONFIG_VALUE_2: 'false',
  GIT_CONFIG_KEY_3: 'core.askPass', GIT_CONFIG_VALUE_3: '/bin/false',
};

export function safeDirectory(root: string) {
  // Git interprets a final /* as a wildcard that would also trust sibling repositories.
  return root.endsWith('/*') ? '' : root;
}

export function gitEnvironment(): NodeJS.ProcessEnv {
  return {
    PATH: '/usr/bin:/bin', LANG: 'C.UTF-8', LC_ALL: 'C.UTF-8',
    RUNNER_TRACKING_ID: process.env.RUNNER_TRACKING_ID,
    ...isolatedGit, GIT_OPTIONAL_LOCKS: '0',
  };
}

type Checkout = {cwd: string; root: string};
async function gitResult(checkout: Checkout, args: string[], acceptedExitCodes = [0]): Promise<ProcessResult> {
  const result = await runProcess('/usr/bin/git', [
    '-c', 'safe.directory=' + safeDirectory(checkout.root),
    '-c', 'core.untrackedCache=false', '-c', 'core.warnAmbiguousRefs=true', ...args,
  ], { cwd: checkout.cwd, env: gitEnvironment(), timeoutMs: 30_000 });
  if (!acceptedExitCodes.includes(result.exitCode) || result.timedOut || result.interrupted || result.signal)
    throw new Error(`Git ${args[0]} failed. Check the checkout and fetch-depth: 0 for PR/diff scans. ${safeLogLines(result.stderr || result.stdout).join("\n")}`);
  return result;
}
export async function git(checkout: Checkout, args: string[]): Promise<string> {
  return (await gitResult(checkout, args)).stdout;
}
async function commit(checkout: Checkout, value: string): Promise<string> {
  const result = await gitResult(checkout, ['rev-parse', '--verify', '--end-of-options', `${value}^{commit}`]);
  // Git can exit successfully after choosing a tag over a branch of the same name.
  if (/\bis ambiguous\b/.test(result.stderr))
    throw new Error('Git revision is ambiguous. Use a full ref name or commit ID.');
  const sha = result.stdout.trim();
  if (!SHA.test(sha)) throw new Error('Git revision did not resolve to a commit ID.');
  return sha;
}
async function containedPath(repository: string, input: string): Promise<string> {
  const path = resolve(repository, input);
  const rel = relative(repository, path);
  if (isAbsolute(rel) || rel === '..' || rel.startsWith(`..${sep}`)) throw new Error('A requested path escapes the repository.');
  let cursor = repository;
  for (const segment of rel.split(sep).filter(Boolean)) {
    cursor = resolve(cursor, segment);
    const stat = await lstat(cursor);
    if (stat.isSymbolicLink()) throw new Error('Requested paths must not traverse symlinks.');
  }
  const info = await lstat(path);
  if (!info.isFile() && !info.isDirectory()) throw new Error('A requested path is not a regular file or directory.');
  return path;
}

export function originMatches(url: string, repository: string, serverUrl: string): boolean {
  // GitHub checkout names are ASCII. Escapes, queries and fragments can
  // change Git's request even when URL resolves to the expected pathname.
  if (/[^A-Za-z0-9_./:@-]/u.test(url)) return false;
  try {
    const host = new URL(serverUrl).hostname;
    const sshUser = host === 'github.com' ? 'git' : host.slice(0, -'.ghe.com'.length);
    const remote = parseGitRemote(url);
    if (!remote) return false;
    const parsed = remote.url;
    const ssh = parsed.protocol === 'ssh:';
    if (!remote.scpStyle) {
      // Git dispatches helpers by literal scheme and sends SSH paths verbatim.
      const prefix = ssh ? `ssh://${sshUser}@` : 'https://';
      if (!url.startsWith(prefix) || url.slice(url.indexOf('/', prefix.length)) !== parsed.pathname)
        return false;
    }
    const originHost = parsed.hostname.toLowerCase();
    const matchesHost = (originHost === host && (!parsed.port || (ssh && parsed.port === '22'))) ||
      (host === 'github.com' && ssh && originHost === 'ssh.github.com' && parsed.port === '443');
    return matchesHost && !parsed.password &&
      (ssh ? parsed.username === sshUser : parsed.protocol === 'https:' && !parsed.username) &&
      remote.path.replace(/\/$/, '').replace(/\.git$/, '').toLowerCase() === repository.toLowerCase();
  } catch { return false; }
}

async function checkoutOriginsMatch(checkout: Checkout, event: EventContext): Promise<boolean> {
  // Git fetch uses the first URL, while config --get returns the last.
  // Read NUL-delimited values so a newline inside one URL cannot split it in two.
  const raw = await git(checkout, ['config', '--no-includes', '--null', '--get-all', 'remote.origin.url']);
  const configured = raw.slice(0, -1).split('\0');
  const reset = configured.lastIndexOf('');
  const active = configured.slice(reset + 1);
  if (!active.length || !active.every(url => originMatches(url, event.repository, event.serverUrl))) return false;

  // Older Git versions retain URLs before an empty entry.
  return reset < 0 || await git(checkout, ['remote', 'get-url', '--all', 'origin']) === active.join('\n') + '\n';
}

export async function resolveTarget(inputs: Inputs, event: EventContext): Promise<Target> {
  const pr = validateEvent(event);
  const path = await realpath(inputs.repository, {encoding: 'buffer'});
  if (!isUtf8(path)) throw new Error('The resolved repository path must be UTF-8.');
  const repository = path.toString();
  // Bind trust once to the selected root, even when Git inspects a nested checkout.
  const checkout = {cwd: repository, root: repository};
  // Git reports an empty prefix at the root. Avoid decoding its raw worktree path.
  if (await git(checkout, ['rev-parse', '--is-inside-work-tree', '--show-prefix']) !== 'true\n\n')
    throw new Error('repository must point to the checkout root. Use paths for folders within it.');
  const configKeys = (await git(checkout, ['config', '--show-scope', '--no-includes', '--name-only', '--list']))
    .toLowerCase().split('\n').filter(key => /^(?:local|worktree)\t/.test(key)).map(key => key.slice(key.indexOf('\t') + 1));
  if (configKeys.some(key => /^credential\.|^http\..*extraheader$|^include\.path$|^includeif\..*\.path$|^core\.sshcommand$|^url\..*\.insteadof$/.test(key)))
    throw new Error('The checkout retains Git authentication or external configuration. Use actions/checkout with persist-credentials: false and a dedicated clean job. Credential values have not been printed.');
  if (!await checkoutOriginsMatch(checkout, event))
    throw new Error('The checkout origin does not match GITHUB_SERVER_URL and GITHUB_REPOSITORY. Cross-repository checkouts are not supported.');
  const scannedSha = await commit(checkout, 'HEAD');
  if (pr && scannedSha !== pr.head) throw new Error('PR scans must check out github.event.pull_request.head.sha, not the merge commit.');
  if (!pr && scannedSha !== event.sha) throw new Error('Checkout HEAD must match GITHUB_SHA. Select the intended branch when dispatching; do not silently check out a different revision.');
  const status = await git(checkout, ['status', '--porcelain=v1', '-z', '--untracked-files=normal']);
  if (status) throw new Error('The checkout has local changes. Scan a clean checkout.');

  for (const path of inputs.paths) await containedPath(repository, path);
  let diffBase: string | undefined;
  let emptyDiff = false;
  if (inputs.scope === 'diff') {
    if (inputs.diffBase) diffBase = await commit(checkout, inputs.diffBase);
    else if (pr) {
      diffBase = (await git(checkout, ['merge-base', '--all', pr.base, scannedSha])).trim();
      if (!SHA.test(diffBase))
        throw new Error('Git did not return a unique PR merge base. Update the PR branch from its target branch or set diff-base to the intended comparison commit.');
    } else throw new Error('diff-base is required for diff scans outside pull_request events.');
    emptyDiff = (await gitResult(checkout, ['diff', '--no-ext-diff', '--no-textconv', '--ignore-submodules=none', '--quiet', diffBase, scannedSha, '--'], [0, 1])).exitCode === 0;
  }
  const analysisRef = pr ? `refs/pull/${pr.number}/head` : event.ref;
  const publishable = /^refs\/(heads|tags|pull)\//.test(analysisRef);
  return { repository, scannedSha, analysisRef: publishable ? analysisRef : '', publishable, emptyDiff,
    ...(diffBase !== undefined && {diffBase}) };
}
