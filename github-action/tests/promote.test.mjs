import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { promote, record } from '../scripts/promote.mjs';

// The release job commits six files and attaches the manifest and SBOM.
const published = [
  'package.json', 'package-lock.json', 'runtime/package.json', 'runtime/package-lock.json',
  'dist/index.cjs', 'dist/post.cjs', 'build/release-manifest.json', 'build/sbom.cdx.json',
];

const context = {
  RELEASE_VERSION: '99.1.2',
  RELEASE_SHA: 'a'.repeat(40),
  CLI_INTEGRITY: 'sha512-synthetic',
  GITHUB_RUN_ID: '123',
  GITHUB_RUN_ATTEMPT: '2',
};

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'action-promotion-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const target = join(root, 'target');
  await mkdir(target);
  const payload = join(root, 'distribution.json');
  const source = join(root, 'source');
  for (const name of published) {
    const path = join(source, name);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, `\uFEFFverified ${name} 🚀\r\n`);
  }
  const digest = await record(source, payload, context);
  return { source, target, payload, digest };
}

test('promotes the independently verified payload on a failed-job retry', async t => {
  const { source, target, payload, digest } = await fixture(t);
  const retry = { ...context, GITHUB_RUN_ATTEMPT: '3', VERIFIED_RUN_ATTEMPT: '2' };
  await mkdir(join(target, 'dist'));
  await writeFile(join(target, 'dist/post.cjs'), 'previous cleanup');
  await promote(digest, payload, target, retry);
  for (const name of published) {
    assert.deepEqual(await readFile(join(target, name)), await readFile(join(source, name)), name);
  }
  assert.equal(await record(target, undefined, retry), digest);
  // The verifier must also refuse a digest for malformed UTF-8.
  await writeFile(join(source, 'dist/index.cjs'), Buffer.from([0xff]));
  await assert.rejects(record(source, undefined, context), { code: 'ERR_ENCODING_INVALID_ENCODED_DATA' });
});

test('verifies the exact digest before parsing or writing', async t => {
  const { target, payload, digest } = await fixture(t);
  await assert.rejects(promote('', payload, target, context), /Missing verifier digest/);
  const original = await readFile(payload, 'utf8');
  for (const bytes of [original + ' ', 'invalid JSON']) {
    await writeFile(payload, bytes);
    await assert.rejects(promote(digest, payload, target, context), /differs from verification/);
  }
  await assert.rejects(readFile(join(target, 'package.json')), { code: 'ENOENT' });
});

test('the payload must identify the same release, run and verification attempt', async t => {
  const { target, payload, digest } = await fixture(t);
  for (const key of Object.keys(context)) {
    const other = { ...context, [key]: context[key] + '-wrong' };
    await assert.rejects(promote(digest, payload, target, other), /different release\/run/, key);
  }
  await assert.rejects(readFile(join(target, 'package.json')), { code: 'ENOENT' });
});

test('rejects invalid file contents before replacing any checkout files', async t => {
  const { target, payload } = await fixture(t);
  const first = join(target, 'package.json');
  await writeFile(first, 'original');
  const document = JSON.parse(await readFile(payload, 'utf8'));
  for (const malformed of [null, '\uD800']) {
    document.files['build/sbom.cdx.json'] = malformed;
    const bytes = JSON.stringify(document);
    await writeFile(payload, bytes);
    const digest = createHash('sha256').update(bytes).digest('hex');
    await assert.rejects(promote(digest, payload, target, context), /Invalid encoding for build\/sbom\.cdx\.json/);
    assert.equal(await readFile(first, 'utf8'), 'original');
  }
});

test('rejects linked destinations before writing the distribution', async t => {
  const { target, payload, digest } = await fixture(t);
  const outside = join(target, '../outside');
  await writeFile(outside, 'untouched');
  await mkdir(join(target, 'build'));
  await symlink(outside, join(target, 'build/sbom.cdx.json'));
  await assert.rejects(promote(digest, payload, target, context), /must be a regular file/);
  assert.equal(await readFile(outside, 'utf8'), 'untouched');
  await assert.rejects(readFile(join(target, 'package.json')), { code: 'ENOENT' });
});
