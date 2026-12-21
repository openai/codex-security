import { execFileSync } from 'node:child_process';
import type { TestContext } from 'node:test';
import { tmpdir } from 'node:os';
import { cp, mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import sampleCoverage from '../../plugins/codex-security/examples/legacy-completed-scan/coverage.json' with { type: 'json' };
import sampleFindings from '../../plugins/codex-security/examples/legacy-completed-scan/findings.json' with { type: 'json' };
import sampleManifest from '../../plugins/codex-security/examples/legacy-completed-scan/scan-manifest.json' with { type: 'json' };
import type { CoverageDocument, Finding, ScanManifest } from '../../sdk/typescript/src/models.ts';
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

export async function copyCompletedScan(destination: string, revision: string): Promise<ScanFixture> {
  await cp(new URL('./fixtures/completed-scan/', import.meta.url), destination, { recursive: true });
  for (const name of ['scan-manifest.json', 'findings.json', 'coverage.json']) {
    await cp(new URL(`../../plugins/codex-security/examples/legacy-completed-scan/${name}`, import.meta.url), join(destination, name));
  }
  const manifestPath = join(destination, 'scan-manifest.json');
  const source = structuredClone(sampleManifest);
  const manifest = {...source, scan: {...source.scan, target: {...source.scan.target, kind: 'git_revision' as const, revision}}};
  await writeFile(manifestPath, JSON.stringify(manifest));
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

export function outputValues(text: string): Record<string, string> {
  const values: Record<string, string> = {};
  const lines = text.split(/\r?\n/u);
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    const marker = line.indexOf('<<');
    if (marker < 0) continue;
    const name = line.slice(0, marker);
    const delimiter = line.slice(marker + 2);
    const value: string[] = [];
    while (++index < lines.length && lines[index] !== delimiter) value.push(lines[index]);
    values[name] = value.join('\n');
  }
  return values;
}
