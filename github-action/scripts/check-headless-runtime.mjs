// Exercise the Action with a frozen, CI-only subset of the packed SDK.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFile, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseDocument } from 'yaml';

const [tarball] = process.argv.slice(2);
assert.ok(tarball && process.argv.length === 3, 'Expected one packed SDK tarball');
const action = resolve(import.meta.dirname, '..');
const sdk = resolve(action, '../sdk/typescript');
const omitted = ['ink', 'react', 'add-mcp'];
const { name, version } = JSON.parse(await readFile(join(sdk, 'package.json'), 'utf8'));
const candidate = await mkdtemp(join(process.env.RUNNER_TEMP || tmpdir(), 'action-headless-'));
try {
  execFileSync('tar', ['-xzf', resolve(tarball), '--strip-components=1', '-C', candidate]);
  const manifestPath = join(candidate, 'package.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  assert.equal(manifest.name, name);
  assert.equal(manifest.version, version);

  // Derive only the production importer. Keep every locked resolution and integrity.
  const lock = parseDocument(await readFile(join(sdk, 'pnpm-lock.yaml'), 'utf8'));
  if (lock.errors.length) throw lock.errors[0];
  for (const dep of omitted) {
    assert.ok(Object.hasOwn(manifest.dependencies, dep), `Missing ${dep} in the packed SDK`);
    assert.ok(lock.deleteIn(['importers', '.', 'dependencies', dep]), `Missing ${dep} in the SDK lock`);
    delete manifest.dependencies[dep];
  }
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
  await writeFile(join(candidate, 'pnpm-lock.yaml'), lock.toString({lineWidth: 0}));
  await copyFile(join(sdk, 'pnpm-workspace.yaml'), join(candidate, 'pnpm-workspace.yaml'));
  execFileSync('pnpm', ['install', '--prod', '--frozen-lockfile', '--ignore-scripts'], {cwd: candidate, stdio: 'inherit'});

  const fromCandidate = createRequire(manifestPath);
  const inventory = await readdir(join(candidate, 'node_modules/.pnpm'));
  for (const dep of omitted) {
    assert.throws(() => fromCandidate.resolve(dep), {code: 'MODULE_NOT_FOUND'});
    assert.ok(!inventory.some(entry => entry.startsWith(`${dep}@`)), `Unexpected transitive ${dep}`);
  }
  fromCandidate.resolve('@openai/codex/package.json');
  const pdf = await import(pathToFileURL(fromCandidate.resolve('pdfjs-dist/legacy/build/pdf.mjs')).href);
  assert.equal(typeof pdf.getDocument, 'function');
  execFileSync('npm', ['run', 'test:cli', '--', candidate, version], {cwd: action, stdio: 'inherit'});
} finally {
  await rm(candidate, {recursive: true, force: true});
}
