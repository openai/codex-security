import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { join } from 'node:path';
import test from 'node:test';
import { testDirectory } from './fixtures.ts';

test('the artifact SDK loads after the reports are staged', async t => {
  const root = await testDirectory(t);
  const artifact = import.meta.resolve('@actions/artifact');
  const hooks = registerHooks({
    load(url, context, nextLoad) {
      if (url !== artifact) return nextLoad(url, context);
      const [staging] = readdirSync(root);
      assert.ok(staging, 'the artifact SDK loaded before staging began');
      assert.equal(readFileSync(join(root, staging, 'findings.json'), 'utf8'), '{}');
      return {
        format: 'module', shortCircuit: true,
        source: 'export class DefaultArtifactClient { async uploadArtifact() { return {id: 17}; } }',
      };
    },
  });
  t.after(() => hooks.deregister());
  await import('../src/main.ts');
  const { uploadReports } = await import('../src/artifacts.ts');
  const reports = new Map([['findings.json', Buffer.from('{}')]]);
  assert.equal(await uploadReports(reports, {artifactName: 'reports', retentionDays: 7}, root), 17);
});
