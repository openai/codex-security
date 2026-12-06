// Exercise the Action with a frozen, CI-only subset of the packed SDK.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFile, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parse, stringify } from 'yaml';
import sdkManifest from '../../sdk/typescript/package.json' with { type: 'json' };

const [tarball] = process.argv.slice(2);
assert.ok(tarball && process.argv.length === 3, 'Expected one packed SDK tarball');
const action = resolve(import.meta.dirname, '..');
const sdk = resolve(action, '../sdk/typescript');
const omitted = ['ink', 'react', 'add-mcp'];
const candidate = await mkdtemp(join(process.env.RUNNER_TEMP || tmpdir(), 'action-headless-'));
try {
  execFileSync('tar', ['-xzf', resolve(tarball), '--strip-components=1', '-C', candidate]);
  const manifestPath = join(candidate, 'package.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  assert.equal(manifest.name, sdkManifest.name);
  assert.equal(manifest.version, sdkManifest.version);

  // Derive only the production importer. Keep every locked resolution and integrity.
  const lock = parse(await readFile(join(sdk, 'pnpm-lock.yaml'), 'utf8'));
  const locked = lock.importers['.'].dependencies;
  for (const dep of omitted) {
    assert.ok(Object.hasOwn(manifest.dependencies, dep), `Missing ${dep} in the packed SDK`);
    assert.equal(manifest.dependencies[dep], locked[dep]?.specifier, `Packed ${dep} differs from the SDK lock`);
    delete manifest.dependencies[dep];
    delete locked[dep];
  }
  await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
  await writeFile(join(candidate, 'pnpm-lock.yaml'), stringify(lock, {lineWidth: 0}));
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
  execFileSync('npm', ['run', 'test:cli', '--', candidate, manifest.version], {cwd: action, stdio: 'inherit'});
} finally {
  await rm(candidate, {recursive: true, force: true});
}
