// Stage a CI-only headless Action candidate from the exact packed SDK and its reviewed lock.
import {execFileSync} from 'node:child_process';
import {copyFile, readFile, writeFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {parseDocument} from 'yaml';

const [tarball, destination] = process.argv.slice(2);
if (!tarball || !destination || process.argv.length !== 4) {
  throw new Error('Expected the packed SDK tarball and an empty candidate directory');
}
const sdk = resolve(import.meta.dirname, '../../sdk/typescript');
const expected = JSON.parse(await readFile(resolve(sdk, 'package.json'), 'utf8'));
const candidate = resolve(destination);
execFileSync('tar', ['-xzf', resolve(tarball), '--strip-components=1', '-C', candidate]);
const manifestPath = resolve(candidate, 'package.json');
const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
if (manifest.name !== expected.name || manifest.version !== expected.version) {
  throw new Error('Packed SDK does not match the current source manifest');
}
let lockText = await readFile(resolve(sdk, 'pnpm-lock.yaml'), 'utf8');
const lock = parseDocument(lockText);
if (lock.errors.length) throw lock.errors[0];
const dependencies = lock.getIn(['importers', '.', 'dependencies']);
const removals = [];
for (const name of ['ink', 'react', 'add-mcp']) {
  const entry = dependencies?.items.find(pair => pair.key.value === name);
  if (!manifest.dependencies[name] || !entry) {
    throw new Error(`Expected ${name} in both the packed SDK and SDK lock`);
  }
  delete manifest.dependencies[name];
  removals.push([lockText.lastIndexOf('\n', entry.key.range[0]) + 1, entry.value.range[2]]);
}
// Preserve all reviewed package resolutions and integrity bytes verbatim.
for (const [start, end] of removals.sort((a, b) => b[0] - a[0]))
  lockText = lockText.slice(0, start) + lockText.slice(end);
await writeFile(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
await writeFile(resolve(candidate, 'pnpm-lock.yaml'), lockText);
await copyFile(resolve(sdk, 'pnpm-workspace.yaml'), resolve(candidate, 'pnpm-workspace.yaml'));
