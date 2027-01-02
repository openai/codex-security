import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { parse } from 'yaml';
import { testDirectory } from './fixtures.ts';

const workflow = parse(readFileSync(new URL('../examples/split-sarif.yml', import.meta.url), 'utf8'));
const {scan, publish} = workflow.jobs;
const step = (job: typeof scan, id: string) => job.steps.find((entry: {id?: string}) => entry.id === id);
const action = (job: typeof scan, name: string) => job.steps.find((entry: {uses?: string}) => entry.uses?.startsWith(name + '@'));

test('split publishing scans only a live default-branch push with read-only GitHub permissions', () => {
  assert.deepEqual(Object.keys(workflow.on), ['push']);
  assert.deepEqual(workflow.permissions, {});
  assert.deepEqual(scan.permissions, {contents: 'read'});
  assert.equal(scan.if, "github.event.deleted == false && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)");
  const guard = scan.steps[0];
  assert.equal(guard.env.DEFAULT_BRANCH, '${{ github.event.repository.default_branch }}');
  const branch = { DEFAULT_BRANCH: 'main', GITHUB_REF: 'refs/heads/main' };
  assert.equal(run(guard.run, branch).status, 0);
  assert.notEqual(run(guard.run, { ...branch, GITHUB_REF: 'refs/heads/Main' }).status, 0);
  const checkout = action(scan, 'actions/checkout');
  assert.deepEqual(checkout.with, {ref:'${{ github.sha }}', 'persist-credentials':false});
});

function run(command: string, environment: Record<string, string>, cwd = process.cwd()) {
  return spawnSync('/bin/bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', command], {
    cwd, encoding:'utf8', env:{PATH:process.env.PATH, ...environment},
  });
}

test('eligible SARIF survives a severity failure while the scan job remains failed', () => {
  assert.equal(step(scan, 'security')['continue-on-error'], undefined);
  // A status function in each gate overrides GitHub's implicit success() after a failure.
  assert.equal(step(scan, 'stage').if, "${{ !cancelled() && steps.security.outputs.sarif-upload-ready == 'true' }}");
  const transfer = action(scan, 'actions/upload-artifact');
  assert.equal(transfer.if, "${{ !cancelled() && steps.stage.outcome == 'success' }}");
  assert.equal(transfer.id, 'sarif');
  assert.equal(scan.outputs['transfer-outcome'], '${{ steps.sarif.outcome }}');
  assert.equal(publish.if, "${{ !cancelled() && needs.scan.outputs.transfer-outcome == 'success' }}");
  assert.deepEqual(transfer.with, {
    path: '${{ runner.temp }}/${{ env.SARIF_NAME }}',
    archive: false,
    'retention-days': 1,
    'if-no-files-found': 'error',
  });
});

test('a fresh publisher rejects revision mismatches and selects the exact artifact from this run', () => {
  assert.equal(publish.needs, 'scan');
  assert.deepEqual(publish.permissions, {actions:'read', contents:'read', 'security-events':'write'});
  assert.equal(action(publish, 'actions/checkout'), undefined);
  const verify = publish.steps[0];
  assert.equal(scan.outputs['artifact-id'], '${{ steps.sarif.outputs.artifact-id }}');
  assert.equal(scan.outputs['scanned-sha'], '${{ steps.security.outputs.scanned-sha }}');
  assert.equal(scan.outputs['analysis-ref'], '${{ steps.security.outputs.analysis-ref }}');
  assert.equal(verify.env.SCANNED_SHA, '${{ needs.scan.outputs.scanned-sha }}');
  assert.equal(verify.env.ANALYSIS_REF, '${{ needs.scan.outputs.analysis-ref }}');
  assert.equal(verify.env.ARTIFACT_ID, '${{ needs.scan.outputs.artifact-id }}');
  const expected = {GITHUB_SHA:'a'.repeat(40), GITHUB_REF:'refs/heads/main'};
  const matching = {...expected, SCANNED_SHA:expected.GITHUB_SHA, ANALYSIS_REF:expected.GITHUB_REF, ARTIFACT_ID:'123'};
  assert.equal(run(verify.run, matching).status, 0);
  assert.notEqual(run(verify.run, {...matching, SCANNED_SHA:'b'.repeat(40)}).status, 0);
  assert.notEqual(run(verify.run, {...matching, ANALYSIS_REF:'refs/heads/other'}).status, 0);
  for (const artifact of ['', '123,456', 'other']) assert.notEqual(run(verify.run, {...matching, ARTIFACT_ID:artifact}).status, 0);
  const download = action(publish, 'actions/download-artifact');
  assert.deepEqual(download.with, {
    'artifact-ids': '${{ needs.scan.outputs.artifact-id }}',
    path: '${{ runner.temp }}/codex-security-sarif',
    'digest-mismatch': 'error',
    'skip-decompress': true,
  });
  const upload = action(publish, 'github/codeql-action/upload-sarif');
  assert.equal(upload.with.sha, '${{ github.sha }}');
  assert.equal(upload.with.ref, '${{ github.ref }}');
  assert.equal(upload.with.sarif_file, download.with.path);
});

test('a retried publisher accepts only the original scan attempt’s staged file', async t => {
  const root = await testDirectory(t);
  const directory = join(root, 'codex-security-sarif');
  mkdirSync(directory);
  const source = join(root, 'results.sarif');
  writeFileSync(source, '{"runs":[]}');
  const verify = publish.steps.find((entry: Record<string, string>) => entry['working-directory']);
  assert.equal(verify['working-directory'], action(publish, 'actions/download-artifact').with.path);
  assert.equal(scan.outputs['sarif-name'], scan.env.SARIF_NAME);
  assert.equal(verify.env.SARIF_NAME, '${{ needs.scan.outputs.sarif-name }}');
  const filename = (runId: string, attempt: string) => scan.env.SARIF_NAME
    .replace('${{ github.run_id }}', runId).replace('${{ github.run_attempt }}', attempt);
  const name = filename('42', '1');
  const expected = join(directory, name);
  const check = (reportName = name, runId = '42') => run(verify.run, {
    GITHUB_RUN_ID: runId, GITHUB_RUN_ATTEMPT: '2', SARIF_NAME: reportName,
  }, directory).status;
  assert.notEqual(check(), 0);
  const stage = step(scan, 'stage');
  assert.equal(stage.env.SARIF_PATH, '${{ steps.security.outputs.sarif-path }}');
  const staged = run(stage.run, {RUNNER_TEMP: directory, SARIF_PATH: source, SARIF_NAME: name});
  assert.equal(staged.status, 0, staged.stderr);
  assert.deepEqual(readFileSync(expected), readFileSync(source));
  assert.notEqual(check(filename('42', '2')), 0);
  assert.notEqual(check(name, '43'), 0);
  assert.notEqual(check('../results.sarif'), 0);
  assert.equal(check(), 0);
  writeFileSync(join(directory, '.extra'), 'x');
  assert.notEqual(check(), 0);
  rmSync(join(directory, '.extra'));
  rmSync(expected);
  symlinkSync(source, expected);
  assert.notEqual(check(), 0);
});
