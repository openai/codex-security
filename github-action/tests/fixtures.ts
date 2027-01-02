import childProcess, { execFileSync, type SpawnOptions } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import type { TestContext } from 'node:test';
import { tmpdir } from 'node:os';
import { cp, mkdir, mkdtemp, realpath, rm } from 'node:fs/promises';
import { join } from 'node:path';
import sampleCoverage from '../../plugins/codex-security/examples/legacy-completed-scan/coverage.json' with { type: 'json' };
import sampleFindings from '../../plugins/codex-security/examples/legacy-completed-scan/findings.json' with { type: 'json' };
import sampleManifest from '../../plugins/codex-security/examples/legacy-completed-scan/scan-manifest.json' with { type: 'json' };
import type { CoverageDocument, Finding, ScanManifest } from '../../plugins/codex-security/mcp-app/src/models.ts';
import { gitEnvironment } from '../src/targets.ts';

export async function testDirectory(t: TestContext) {
  const root = await mkdtemp(join(await realpath(tmpdir()), 'action-test-'));
  t.after(() => rm(root, {recursive: true, force: true, maxRetries: 10}));
  return root;
}

export function preserveEnvironment(t: TestContext) {
  const previous = {...process.env};
  t.after(() => {
    for (const name of Object.keys(process.env)) if (!Object.hasOwn(previous, name)) delete process.env[name];
    Object.assign(process.env, previous);
  });
}

// Tests vary the legacy reports, including incomplete fields and scans without coverage.
type Scan = ScanManifest['scan'];
export interface ScanFixture {
  manifest: {scan: Pick<Scan, 'id' | 'scope' | 'review'> & {
    status: string;
    coverageRef?: string;
    target: Pick<Scan['target'], 'kind' | 'revision' | 'baseRevision' | 'headRevision'>;
  }};
  findings: {scanId: string; findings: (Pick<Finding, 'title' | 'summary' | 'occurrenceId' | 'locations'> & {severity: {level: string}})[]};
  coverage?: Omit<typeof sampleCoverage, 'deferred' | 'explicitExclusions'> & Pick<CoverageDocument, 'explicitExclusions'> & {
    deferred: Partial<CoverageDocument['deferred'][number]>[];
  };
  scanDir: string;
  sarifPath: string;
}

export async function scanFixture(destination: string, revision: string): Promise<ScanFixture> {
  await cp(new URL('./fixtures/completed-scan/', import.meta.url), destination, { recursive: true });
  const source = structuredClone(sampleManifest);
  const manifest = {...source, scan: {...source.scan, target: {...source.scan.target, kind: 'git_revision' as const, revision}}};
  return {
    manifest,
    findings: structuredClone(sampleFindings),
    coverage: structuredClone(sampleCoverage),
    scanDir: destination,
    sarifPath: join(destination, 'exports/results.sarif'),
  };
}

export async function initGitFixture(cwd: string) {
  await mkdir(cwd, {recursive: true});
  const env = gitEnvironment();
  const windows = process.platform === 'win32';
  if (windows) {
    env.PATH = process.env.PATH;
    env.SystemRoot = process.env.SystemRoot;
  }
  const git = (...args: string[]) => execFileSync(windows ? 'git.exe' : '/usr/bin/git', [
    '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
    '-c', 'core.hooksPath=/dev/null', '-c', 'commit.gpgsign=false', ...args,
  ], {cwd, env, encoding: 'utf8', stdio: 'pipe'}).trim();
  git('init', '-q', '-b', 'main');
  return git;
}

/** Git's own test switch: treat every repository as owned by another user. */
export const differentOwner = {GIT_TEST_ASSUME_DIFFERENT_OWNER: '1'};

/** Set the switch for child processes only, so production code never sees it. */
export function simulateDifferentOwner(t: TestContext): void {
  const {spawn} = childProcess;
  const run = (file: string, args: string[], options: SpawnOptions) =>
    spawn(file, args, {...options, env: {...options.env, ...differentOwner}});
  const mocked = t.mock.method(childProcess, 'spawn', run as typeof spawn);
  syncBuiltinESMExports();
  t.after(() => { mocked.mock.restore(); syncBuiltinESMExports(); });
}

export function outputValues(text: string): Record<string, string> {
  const values: Record<string, string> = {};
  const lines = text.split(/\r?\n/u).values();
  for (const line of lines) {
    const marker = line.indexOf('<<');
    if (marker < 0) continue;
    const name = line.slice(0, marker);
    const delimiter = line.slice(marker + 2);
    const value: string[] = [];
    for (const part of lines) {
      if (part === delimiter) break;
      value.push(part);
    }
    values[name] = value.join('\n');
  }
  return values;
}
