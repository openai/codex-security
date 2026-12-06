import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

test('the artifact SDK loads only when the uploader is requested', () => {
  const probe = `
    import assert from 'node:assert/strict';
    import { mkdtemp, rm } from 'node:fs/promises';
    import { registerHooks } from 'node:module';
    import { tmpdir } from 'node:os';
    import { join } from 'node:path';
    const artifact = import.meta.resolve('@actions/artifact');
    let loaded = false;
    registerHooks({
      load(url, context, nextLoad) {
        if (url === artifact) {
          loaded = true;
          return {
            format: 'module', shortCircuit: true,
            source: 'export class DefaultArtifactClient { async uploadArtifact() { return {id: 17}; } }',
          };
        }
        return nextLoad(url, context);
      },
    });
    await import('./src/main.ts');
    assert.equal(loaded, false, 'the Action loaded the artifact SDK at startup');
    const { uploadReports } = await import('./src/artifacts.ts');
    const root = await mkdtemp(join(tmpdir(), 'artifact-loading-'));
    try {
      const id = await uploadReports(new Map([['findings.json', Buffer.from('{}')]]), {artifactName: 'reports', retentionDays: 7}, root);
      assert.equal(id, 17);
      assert.equal(loaded, true, 'the uploader did not load the artifact SDK');
    } finally { await rm(root, {recursive: true, force: true}); }
  `;
  const result = spawnSync(process.execPath, ['--input-type=module', '--eval', probe], {
    cwd: fileURLToPath(new URL('..', import.meta.url)),
    encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr || result.stdout);
});
