import test from 'node:test';
import assert from 'node:assert/strict';
import { readdir } from 'node:fs/promises';
import { uploadReports } from '../src/artifacts.ts';
import { parseInputs } from '../src/inputs.ts';
import { artifactService, preserveEnvironment, temporaryDirectory } from './fixtures.ts';

test('enterprise artifacts use the runner results service through the real client', async t => {
  // Stop after artifact creation so this test needs no external blob service.
  const service = await artifactService(t, { ok: false });
  preserveEnvironment(t);
  const root = await temporaryDirectory(t, 'action-artifact-');
  Object.assign(process.env, service.environment, {GITHUB_SERVER_URL: 'https://example-enterprise.ghe.com'});
  await assert.rejects(uploadReports(new Map([['findings.json', Buffer.from('{}')]]), parseInputs(() => '', root), root),
    /CreateArtifact: response from backend was not ok/);
  assert.equal(service.requests.length, 1);
  assert.match(service.requests[0].url ?? '', /\/twirp\/.*\.ArtifactService\/CreateArtifact$/);
  assert.equal(service.requests[0].authorization, `Bearer ${service.environment.ACTIONS_RUNTIME_TOKEN}`);
  const body = JSON.parse(service.requests[0].body);
  assert.equal(body.workflow_run_backend_id, 'synthetic-run');
  assert.equal(body.workflow_job_run_backend_id, 'synthetic-job');
  assert.equal(body.name, 'codex-security');
  assert.deepEqual(await readdir(root), []);
});
