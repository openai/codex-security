import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parse } from 'yaml';

const workflow = parse(readFileSync(new URL('../examples/split-sarif.yml', import.meta.url), 'utf8'));
const {scan, publish} = workflow.jobs;
const step = (job: typeof scan, name: string) => job.steps.find((entry: {name?: string}) => entry.name === name);

test('split publishing scans only a live default-branch push with read-only GitHub permissions', () => {
  assert.deepEqual(Object.keys(workflow.on), ['push']);
  assert.deepEqual(workflow.permissions, {});
  assert.deepEqual(scan.permissions, {contents: 'read'});
  const evaluate = new Function('github', 'format', `return (${scan.if});`);
  const context = (ref: string, deleted = false) => ({ref, event:{deleted, repository:{default_branch:'main'}}});
  const format = (template: string, value: string) => template.replace('{0}', value);
  assert.equal(evaluate(context('refs/heads/main'), format), true);
  assert.equal(evaluate(context('refs/heads/feature'), format), false);
  assert.equal(evaluate(context('refs/heads/main', true), format), false);
  const guard = scan.steps[0];
  assert.equal(guard.env.DEFAULT_BRANCH, '${{ github.event.repository.default_branch }}');
  const branch = { DEFAULT_BRANCH: 'main', GITHUB_REF: 'refs/heads/main' };
  assert.equal(run(guard.run, branch).status, 0);
  assert.notEqual(run(guard.run, { ...branch, GITHUB_REF: 'refs/heads/Main' }).status, 0);
  const checkout = scan.steps.find((entry: {uses?: string}) => entry.uses?.startsWith('actions/checkout@'));
  assert.deepEqual(checkout.with, {ref:'${{ github.sha }}', 'persist-credentials':false});
});

function run(command: string, environment: Record<string, string>) {
  return spawnSync('/bin/bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', command], {
    encoding:'utf8', env:{PATH:process.env.PATH, ...environment},
  });
}

function evaluate(expression: string, steps: unknown, needs: unknown, cancelled = false) {
  const source = expression.slice(3, -2).replace(/\.([a-z]+(?:-[a-z]+)+)/g, (_, name) => `[${JSON.stringify(name)}]`);
  return new Function('steps', 'needs', 'cancelled', `return (${source});`)(steps, needs, () => cancelled);
}

test('eligible SARIF survives a severity failure while the scan job remains failed', () => {
  const security = scan.steps.find((entry: {id?: string}) => entry.id === 'security');
  assert.equal(security['continue-on-error'], undefined);
  const stage = step(scan, 'Stage publishable SARIF');
  const transfer = step(scan, 'Transfer only validated SARIF');
  const steps = {security:{outcome:'failure', outputs:{'sarif-upload-ready':'true'}}, stage:{outcome:'success'}};
  assert.equal(evaluate(stage.if, steps, {}), true);
  assert.equal(evaluate(transfer.if, steps, {}), true);
  const needs = {scan:{result:'failure', outputs:{'sarif-upload-ready':'true', 'transfer-outcome':'success'}}};
  assert.equal(evaluate(publish.if, {}, needs), true);
  assert.equal(evaluate(publish.if, {}, needs, true), false);
  needs.scan.outputs['transfer-outcome'] = 'failure';
  assert.equal(evaluate(publish.if, {}, needs), false);
  steps.security.outputs['sarif-upload-ready'] = 'false';
  assert.equal(evaluate(stage.if, steps, {}), false);
  assert.equal(evaluate(transfer.if, steps, {}), false);
  assert.match(transfer.with.path, /github\.run_id.*github\.run_attempt/);
  assert.equal(transfer.with.archive, false);
  assert.equal(transfer.with['retention-days'], 1);
  assert.equal(transfer.with['if-no-files-found'], 'error');
});

test('a fresh publisher rejects revision mismatches and selects the exact artifact from this run', () => {
  assert.equal(publish.needs, 'scan');
  assert.deepEqual(publish.permissions, {actions:'read', contents:'read', 'security-events':'write'});
  assert.equal(publish.steps.some((entry: {uses?: string}) => entry.uses?.startsWith('actions/checkout@')), false);
  const verify = step(publish, 'Verify the scan revision and artifact selection');
  const expected = {GITHUB_SHA:'a'.repeat(40), GITHUB_REF:'refs/heads/main'};
  const matching = {...expected, SCANNED_SHA:expected.GITHUB_SHA, ANALYSIS_REF:expected.GITHUB_REF, ARTIFACT_ID:'123'};
  assert.equal(run(verify.run, matching).status, 0);
  assert.notEqual(run(verify.run, {...matching, SCANNED_SHA:'b'.repeat(40)}).status, 0);
  assert.notEqual(run(verify.run, {...matching, ANALYSIS_REF:'refs/heads/other'}).status, 0);
  for (const artifact of ['', '123,456', 'other']) assert.notEqual(run(verify.run, {...matching, ARTIFACT_ID:artifact}).status, 0);
  const download = step(publish, "Download this run's immutable SARIF artifact");
  assert.equal(download.with['artifact-ids'], '${{ needs.scan.outputs.artifact-id }}');
  assert.equal(download.with['run-id'], undefined);
  assert.equal(download.with['github-token'], undefined);
  assert.equal(download.with['digest-mismatch'], 'error');
  assert.equal(download.with['skip-decompress'], true);
  const upload = step(publish, 'Publish SARIF for the triggering revision');
  assert.equal(upload.with.sha, '${{ github.sha }}');
  assert.equal(upload.with.ref, '${{ github.ref }}');
  assert.equal(upload.with.sarif_file, '${{ steps.report.outputs.path }}');
});

test('a retried publisher accepts only the original scan attempt’s single regular file', () => {
  const root = mkdtempSync(join(tmpdir(), 'split-sarif-'));
  try {
    const directory = join(root, 'codex-security-sarif');
    mkdirSync(directory);
    const expected = join(directory, 'codex-security-sarif-42-1.sarif');
    const verify = step(publish, 'Require exactly one regular SARIF file');
    assert.equal(scan.outputs['scan-attempt'], '${{ github.run_attempt }}');
    assert.equal(verify.env.SCAN_ATTEMPT, '${{ needs.scan.outputs.scan-attempt }}');
    const output = join(root, 'outputs');
    const check = (scanAttempt = '1') => run(verify.run, {
      RUNNER_TEMP: root, GITHUB_OUTPUT: output, GITHUB_RUN_ID: '42',
      GITHUB_RUN_ATTEMPT: '2', SCAN_ATTEMPT: scanAttempt,
    }).status;
    assert.notEqual(check(), 0);
    writeFileSync(expected, '{}');
    assert.notEqual(check('2'), 0);
    assert.notEqual(check('../1'), 0);
    assert.equal(check(), 0);
    assert.equal(readFileSync(output, 'utf8'), `path=${expected}\n`);
    writeFileSync(join(directory, '.extra'), 'x');
    assert.notEqual(check(), 0);
    rmSync(join(directory, '.extra'));
    rmSync(expected);
    symlinkSync('/etc/hosts', expected);
    assert.notEqual(check(), 0);
  } finally { rmSync(root, {recursive:true, force:true}); }
});
