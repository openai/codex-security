import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { distributionFiles, promote, record } from '../scripts/promote.mjs';

const context = { RELEASE_VERSION: '99.1.2', RELEASE_SHA: 'a'.repeat(40), CLI_INTEGRITY: 'sha512-synthetic', GITHUB_RUN_ID: '123', GITHUB_RUN_ATTEMPT: '2' };
async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'action-promotion-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const verifier = join(root, 'verification'), rebuild = join(root, 'rebuild'), target = join(root, 'target');
  const verifiedPayload = join(root, 'verified.json'), payload = join(root, 'rebuilt.json');
  await mkdir(target);
  for (const name of distributionFiles) for (const dir of [verifier, rebuild]) {
    const path = join(dir, name); await mkdir(dirname(path), { recursive: true }); await writeFile(path, `verified ${name}\n`);
  }
  const digest = await record(verifier, verifiedPayload, context);
  assert.equal(await record(rebuild, payload, context), digest);
  return { verifier, rebuild, target, payload, digest };
}

test('promotes the independently verified payload, including a failed-job retry', async t => {
  const f = await fixture(t);
  await promote(f.digest, f.payload, f.target, { ...context, GITHUB_RUN_ATTEMPT: '3', VERIFIED_RUN_ATTEMPT: '2' });
  for (const file of distributionFiles) assert.deepEqual(await readFile(join(f.target, file)), await readFile(join(f.verifier, file)));
});

test('rejects changed payload bytes before parsing, mismatched identity, missing digest and linked destinations', async t => {
  for (const variant of ['tamper', 'invalid-json', 'run', 'attempt', 'source', 'version', 'integrity', 'digest', 'destination-link']) await t.test(variant, async t => {
    const f = await fixture(t); const env = { ...context }; let digest = f.digest;
    if (variant === 'tamper') await writeFile(f.payload, (await readFile(f.payload, 'utf8')) + ' ');
    if (variant === 'invalid-json') await writeFile(f.payload, 'not JSON');
    if (variant === 'digest') digest = '';
    for (const [name, key] of Object.entries({ run: 'GITHUB_RUN_ID', attempt: 'GITHUB_RUN_ATTEMPT', source: 'RELEASE_SHA', version: 'RELEASE_VERSION', integrity: 'CLI_INTEGRITY' })) if (variant === name) env[key] += '-wrong';
    let outside;
    if (variant === 'destination-link') { outside = join(f.target, '../outside'); await writeFile(outside, 'untouched'); await symlink(outside, join(f.target, 'package.json')); }
    await assert.rejects(promote(digest, f.payload, f.target, env), variant === 'invalid-json' ? /differs from verification/ : undefined);
    if (outside) assert.equal(await readFile(outside, 'utf8'), 'untouched');
    else await assert.rejects(readFile(join(f.target, 'package.json')), { code: 'ENOENT' });
  });
});
