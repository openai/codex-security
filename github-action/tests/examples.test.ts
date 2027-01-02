import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { parse } from 'yaml';

const workflow = parse(readFileSync(new URL('../examples/pull-request.yml', import.meta.url), 'utf8'));
const scan = workflow.jobs.security;
const gate = workflow.jobs['required-review'];
const step = gate.steps.find((entry: {env?: Record<string, string>}) => entry.env?.SCAN_JOB_RESULT);

function context(action: string, changes: Record<string, unknown> = {}, fork = false) {
  return {run_id: 42, token: 'synthetic-read-only-token', repository: 'example/repo', server_url: 'https://github.com', event: {
    action, changes, pull_request: {number: 7, head: {sha: 'a'.repeat(40), repo: {full_name: fork ? 'example/fork' : 'example/repo'}}, base: {ref: 'main', sha: 'b'.repeat(40)}},
  }};
}

function evaluate(expression: string, github: ReturnType<typeof context>): unknown {
  // These workflow expressions use the same boolean operators as JavaScript.
  return new Function('github', 'always', `return (${expression});`)(github, () => true);
}

function render(value: string, github: ReturnType<typeof context>): string {
  return value.replace(/\$\{\{([\s\S]*?)\}\}/g, (_, expression) => String(evaluate(expression, github)));
}

test('the required PR check runs even when the scan job is skipped', () => {
  assert.equal(gate.needs, 'security');
  // GitHub applies an implicit success() check to conditions without a status function.
  assert.match(gate.if, /\balways\(\)/);
  assert.equal(evaluate(gate.if, context('synchronize', {}, true)), true);
  assert.deepEqual(scan.outputs, {
    'scan-status': '${{ steps.security.outputs.scan-status }}',
    'skip-reason': '${{ steps.security.outputs.skip-reason }}',
  });
  assert.deepEqual(step.env, {
    SCAN_JOB_RESULT: '${{ needs.security.result }}',
    SCAN_STATUS: '${{ needs.security.outputs.scan-status }}',
    SKIP_REASON: '${{ needs.security.outputs.skip-reason }}',
  });
  assert.equal(evaluate(scan.if, context('synchronize', {}, true)), false);
  const checkout = scan.steps.find((entry: {uses?: string}) => entry.uses?.startsWith('actions/checkout@'));
  assert.equal(checkout.with.ref, '${{ github.event.pull_request.head.sha }}');
  assert.equal(checkout.with['fetch-depth'], 0);
  assert.equal(checkout.with['persist-credentials'], false);
  const action = scan.steps.find((entry: {id?: string}) => entry.id === 'security');
  assert.equal(action.with['fail-on-severity'], 'high');
  for (const required of [scan, action, gate, step]) assert.ok(!required['continue-on-error']);
  assert.equal(step.if, undefined);
});

test('reviewable PR activity starts both jobs, metadata edits leave the required check alone', () => {
  const push = context('synchronize');
  const retarget = context('edited', {base: {ref: {from: 'previous-base'}}});
  for (const github of [context('opened'), push, context('reopened'), context('ready_for_review'), retarget]) {
    const {action} = github.event;
    assert.ok(workflow.on.pull_request.types.includes(action), action);
    assert.equal(evaluate(scan.if, github), true, action);
    assert.equal(evaluate(gate.if, github), true, action);
    assert.equal(render(gate.name, github), 'Codex Security / main');
  }
  for (const field of ['title', 'body']) {
    const edit = context('edited', {[field]: {from: 'previous value'}});
    edit.run_id = 43;
    assert.equal(evaluate(scan.if, edit), false);
    assert.equal(evaluate(gate.if, edit), false);
    assert.notEqual(render(gate.name, edit), render(gate.name, push));
    assert.notEqual(render(workflow.concurrency.group, edit), render(workflow.concurrency.group, push));
  }
});

for (const [jobResult, scanStatus, skipReason, accepted] of [
  ['success', 'completed', '', true],
  ['success', 'skipped', 'empty-diff', true],
  ['success', 'failed', '', false],
  ['success', 'skipped', 'dry-run', false],
  ['success', '', '', false],
  ['failure', 'completed', '', false],
  ['failure', 'skipped', 'empty-diff', false],
  ['cancelled', 'completed', '', false],
  ['skipped', '', '', false],
] as const) {
  test(`required PR check handles ${jobResult}/${scanStatus || 'no scan'}/${skipReason || 'no skip reason'}`, () => {
    const result = spawnSync('/bin/bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', step.run], {
      encoding: 'utf8', env: {PATH: process.env.PATH, SCAN_JOB_RESULT: jobResult, SCAN_STATUS: scanStatus, SKIP_REASON: skipReason},
    });
    assert.ifError(result.error);
    assert.equal(result.status, accepted ? 0 : 1, result.stderr);
  });
}

test('both jobs verify the PR before using its snapshot', () => {
  assert.equal(workflow.permissions['pull-requests'], 'read');
  const verify = scan.steps[0];
  assert.deepEqual(gate.steps[0], verify);
  assert.ok(!verify['continue-on-error']);
  assert.equal(verify.if, undefined);
});

// Return GitHub-shaped responses and run the workflow's actual field selectors.
const gh = `
  gh() {
    [[ "$1" == api && "$GH_TOKEN" == synthetic-read-only-token ]] || return 2
    shift
    local host endpoint query
    while (( $# )); do
      case "$1" in
        --hostname) host=$2; shift 2 ;;
        --jq) query=$2; shift 2 ;;
        *) endpoint=$1; shift ;;
      esac
    done
    [[ "$host" == octocat.ghe.com ]] || return 2
    case "$endpoint" in
      repos/example/repo/pulls/7)
        jq -r "$query" <<< "$CURRENT_PR" || return 2
        [[ "$FAIL_API" != pull ]] ;;
      repos/example/repo/git/ref/heads/release%2F%23canary%25)
        jq -r "$query" <<< "$LIVE_REF" || return 2
        [[ "$FAIL_API" != ref ]] ;;
      *) return 2 ;;
    esac
  }
`;

const snapshot = context('opened');
snapshot.server_url = 'https://octocat.ghe.com';
const {head, base} = snapshot.event.pull_request;
base.ref = 'release/#canary%';

function verifySnapshot({headSha = head.sha, ref = base.ref, baseSha = base.sha, liveSha = base.sha, failApi = ''} = {}) {
  const verify = scan.steps[0];
  const result = spawnSync('/bin/bash', ['-eo', 'pipefail', '-c', gh + verify.run], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH, GITHUB_REPOSITORY: snapshot.repository, GITHUB_SERVER_URL: snapshot.server_url,
      ...Object.fromEntries(Object.entries(verify.env).map(([key, value]) => [key, render(String(value), snapshot)])),
      CURRENT_PR: JSON.stringify({head: {sha: headSha}, base: {ref, sha: baseSha}}),
      LIVE_REF: JSON.stringify({object: {sha: liveSha}}),
      FAIL_API: failApi,
    },
  });
  assert.ifError(result.error);
  return result;
}

test('PR verification accepts the current snapshot on the triggering host with an encoded ref', () => {
  const result = verifySnapshot();
  assert.equal(result.status, 0, result.stderr);
});

const newer = 'c'.repeat(40);
for (const [label, change] of [
  ['stale head', {headSha: newer}],
  ['case-only retarget at the same commit', {ref: 'Release/#canary%'}],
  ['changed PR base', {baseSha: newer}],
  ['cached PR base behind the live branch', {liveSha: newer}],
] as const) {
  test(`PR verification rejects a ${label}`, () => {
    const result = verifySnapshot(change);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /PR head or target changed/);
  });
}

test('a failed API call invalidates even matching snapshot fields', () => {
  for (const failApi of ['pull', 'ref']) {
    assert.equal(verifySnapshot({failApi}).status, 1, failApi);
  }
});

test('case-only retargets isolate old reruns even when the head and base commits match', () => {
  const original = context('opened');
  const current = context('edited', {base: {ref: {from: 'main'}}});
  current.event.pull_request.base.ref = 'Main';
  current.run_id = 43;
  const oldRerun = {...original, run_attempt: 2};
  const group = (github: ReturnType<typeof context>) => render(workflow.concurrency.group, github).toLowerCase();
  assert.notEqual(group(original), group(current));
  assert.equal(group(original), group(oldRerun));
  assert.equal(render(gate.name, current), 'Codex Security / Main');
});
