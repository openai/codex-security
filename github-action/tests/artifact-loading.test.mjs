import assert from 'node:assert/strict';
import { readdir } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import test from 'node:test';
import { testDirectory } from './fixtures.ts';

test('the artifact SDK loads only after all reports are staged', async t => {
  const root = await testDirectory(t);
  const reachedSdk = new Error('Reached the artifact SDK');
  const hooks = registerHooks({
    resolve(name, context, nextResolve) {
      if (name === '@actions/artifact') throw reachedSdk;
      return nextResolve(name, context);
    },
  });
  t.after(() => hooks.deregister());
  await import('../src/main.ts');
  const { uploadReports } = await import('../src/artifacts.ts');
  await assert.rejects(uploadReports(new Map(), {}, root), /no validated reports/);
  const reports = new Map([['findings.json', Buffer.from('{}')]]);
  const invalid = new Map(reports).set('missing/second.json', Buffer.from('{}'));
  await assert.rejects(uploadReports(invalid, {}, root), {code: 'ENOENT'});
  assert.deepEqual(await readdir(root), []);
  await assert.rejects(uploadReports(reports, {}, root), reachedSdk);
  assert.deepEqual(await readdir(root), []);
});
