import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import childProcess, { execFileSync, type SpawnOptions } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { hash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { appendFile, realpath, writeFile, mkdir, symlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { parseInputs } from '../src/inputs.ts';
import { resolveTarget, validateEvent, originMatches, git, gitEnvironment } from '../src/targets.ts';
import { initGitFixture, testDirectory, preserveEnvironment } from './fixtures.ts';

function eventContext(head = 'a'.repeat(40), eventName = 'pull_request', base = head) {
  const repository = 'example/repo';
  const pr = eventName === 'pull_request';
  return {
    eventName, repository, sha:head, serverUrl:'https://github.com',
    ref:pr ? 'refs/pull/7/merge' : 'refs/heads/main',
    payload:pr ? {number:7, pull_request:{
      number:7, head:{sha:head,repo:{full_name:repository}}, base:{sha:base,repo:{full_name:repository}},
    }} : {},
  };
}

async function fixture(t: TestContext, name = '') {
  const path = join(await testDirectory(t), name);
  const run = await initGitFixture(path);
  run('remote','add','origin','https://github.com/example/repo.git');
  await mkdir(join(path,'src')); await writeFile(join(path,'src/app.ts'),'export const n = 1;\n');
  await writeFile(join(path,'SECURITY.md'),'Only authorized boundaries count.\n');
  run('add','.'); run('commit','-m','base'); const base = run('rev-parse','HEAD');
  const change = async (file = 'src/app.ts', text = 'export const n = 2;\n') => {
    await writeFile(join(path,file),text); run('add','.'); run('commit','-m','change'); return run('rev-parse','HEAD');
  };
  const event = (head: string, eventName?: string) => eventContext(head, eventName, base);
  const inputs = (values: Record<string,string>={scope:'diff'}) => parseInputs(key=>values[key]??'',path);
  return {path,run,base,change,event,inputs};
}
test('repository and diff targets require a full checkout', async t => {
  const f = await fixture(t);
  const head = await f.change();
  f.run('sparse-checkout', 'set', '--cone', 'other');
  assert.equal(f.run('status', '--porcelain'), '');
  await assert.rejects(resolveTarget(f.inputs({scope:'repository'}), f.event(head, 'schedule')), /full checkout/);
  await assert.rejects(resolveTarget(f.inputs(), f.event(head)), /full checkout/);
});

test('verify assumed-unchanged files without changing the checkout index', async t => {
  const f = await fixture(t);
  const head = await f.change();
  f.run('update-index', '--assume-unchanged', 'src/app.ts');
  const target = () => resolveTarget(f.inputs(), f.event(head));
  assert.equal((await target()).diffBase, f.base);
  await writeFile(join(f.path, 'src/app.ts'), 'export const n = 3;\n');
  assert.equal(f.run('status', '--porcelain'), '');
  await assert.rejects(target(), /local changes/);
  f.run('update-index', '--skip-worktree', 'src/app.ts');
  await assert.rejects(target(), /full checkout/);
  assert.equal(f.run('ls-files', '-v', 'src/app.ts'), 's src/app.ts');
});

test('private checkout verification does not execute configured filters or hooks', async t => {
  const f = await fixture(t);
  f.run('update-index', '--assume-unchanged', 'src/app.ts');
  f.run('config', 'filter.local.clean', 'echo ran > .git/filter-ran; git show HEAD:src/app.ts');
  await writeFile(join(f.path, '.git/info/attributes'), '*.ts filter=local\n');
  await writeFile(join(f.path, '.git/hooks/post-index-change'), '#!/bin/sh\necho ran > .git/hook-ran\n', {mode:0o755});
  await writeFile(join(f.path, 'src/app.ts'), 'changed\n');
  await assert.rejects(resolveTarget(f.inputs(), f.event(f.base)));
  assert.equal(existsSync(join(f.path, '.git/filter-ran')), false);
  assert.equal(existsSync(join(f.path, '.git/hook-ran')), false);
});

test('private checkout verification compares materialized Git LFS files', async t => {
  const f = await fixture(t);
  const data = Buffer.from([0, 1, 2]);
  const head = await f.change('asset', `version https://git-lfs.github.com/spec/v1\noid sha256:${hash('sha256', data)}\nsize 3\n`);
  f.run('update-index', '--assume-unchanged', 'asset');
  f.run('config', 'filter.lfs.clean', 'git-lfs clean -- %f');
  await writeFile(join(f.path, '.git/info/attributes'), 'asset filter=lfs\n');
  await writeFile(join(f.path, 'asset'), data);
  assert.equal((await resolveTarget(f.inputs(), f.event(head))).scannedSha, head);
  await writeFile(join(f.path, 'asset'), Buffer.from([0, 1, 3]));
  await assert.rejects(resolveTarget(f.inputs(), f.event(head)), /local changes/);
});

async function withSubmodule(t: TestContext) {
  const f = await fixture(t);
  f.run('clone', '--quiet', '--local', '--no-hardlinks', '.', 'lib');
  f.run('update-index', '--add', '--cacheinfo', `160000,${f.base},lib`);
  f.run('commit', '-m', 'Add submodule');
  const event = f.event(f.run('rev-parse', 'HEAD'));
  return { f, target: () => resolveTarget(f.inputs(), event) };
}

test('submodule inspection retains Git ownership checks', async t => {
  const { f, target } = await withSubmodule(t);
  const child = join(f.path, 'lib');
  const {spawn} = childProcess;
  // Simulate a separately owned submodule without changing the parent checkout.
  const run = (file: string, args: string[], options: SpawnOptions) =>
    spawn(file, args, options.cwd === child
      ? {...options, env: {...options.env, GIT_TEST_ASSUME_DIFFERENT_OWNER: '1'}}
      : options);
  const mocked = t.mock.method(childProcess, 'spawn', run as typeof spawn);
  syncBuiltinESMExports();
  t.after(() => { mocked.mock.restore(); syncBuiltinESMExports(); });
  await assert.rejects(target(), /dubious ownership/);
});

test('populated submodules require a full checkout without hidden edits', async t => {
  const { f, target } = await withSubmodule(t);
  f.run('-C', 'lib', 'update-index', '--assume-unchanged', 'src/app.ts');
  assert.equal((await target()).diffBase, f.base);
  await writeFile(join(f.path, 'lib/src/app.ts'), 'changed\n');
  await assert.rejects(target(), /local changes/);
  f.run('-C', 'lib', 'update-index', '--skip-worktree', 'src/app.ts');
  await assert.rejects(target(), /full checkout/);
});

test('an ambiguous diff base requires an explicit ref or commit', async t => {
  const f = await fixture(t);
  f.run('branch', 'release');
  const head = await f.change();
  f.run('tag', 'release', head);
  f.run('config', 'core.warnAmbiguousRefs', 'false');
  const resolve = (base: string) => resolveTarget(f.inputs({scope: 'diff', 'diff-base': base}), f.event(head, 'push'));
  await assert.rejects(resolve('release'), /ambiguous/);
  assert.equal((await resolve('refs/heads/release')).diffBase, f.base);
  assert.equal((await resolve('refs/tags/release')).emptyDiff, true);
  assert.equal((await resolve(f.base)).emptyDiff, false);
});

test('Git children retain the runner marker and surface failure diagnostics', async t => {
  preserveEnvironment(t);
  const path = await testDirectory(t);
  const run = await initGitFixture(path);
  process.env.RUNNER_TRACKING_ID = 'synthetic-git-runner-tracking';
  run('config', 'alias.capture-tracking', '!printf "%s" "$RUNNER_TRACKING_ID"');
  assert.equal(await git(path, ['capture-tracking']), 'synthetic-git-runner-tracking');
  await assert.rejects(git(path, ['show', 'missing-synthetic-revision']), /unknown revision|ambiguous argument/);
});

async function divergedBranches(t: TestContext) {
  const f = await fixture(t);
  const app = await f.change();
  f.run('checkout', '--detach', f.base);
  const policy = await f.change('SECURITY.md', 'Updated policy.\n');
  return {f, app, policy};
}

test('PR target resolves merge base and preserves exact upload head identity', async t => {
  const {f, app, policy} = await divergedBranches(t);
  f.run('checkout', '--detach', app);
  const target = await resolveTarget(f.inputs(), eventContext(app, 'pull_request', policy));
  assert.equal(target.diffBase,f.base); assert.equal(target.scannedSha,app);
  assert.equal(target.analysisRef,'refs/pull/7/head'); assert.equal(target.publishable,true);
});
test('a PR with multiple merge bases must not silently skip a changed file', async t => {
  const {f, app, policy} = await divergedBranches(t);
  // Both commits share two parents. Comparing the PR to policy would hide the app change.
  const merge = (tree: string) => f.run('commit-tree', tree + '^{tree}', '-p', app, '-p', policy, '-m', 'merge');
  const base = merge(app);
  const head = merge(policy);
  f.run('checkout', '--detach', head);
  const event = eventContext(head, 'pull_request', base);
  await assert.rejects(resolveTarget(f.inputs(), event), /unique PR merge base.*diff-base/i);
  const target = await resolveTarget(f.inputs({scope: 'diff', 'diff-base': base}), event);
  assert.equal(target.diffBase, base);
  assert.equal(target.emptyDiff, false);

  // Updating from the target branch should recover the same diff without an override.
  f.run('merge', '--no-edit', '-s', 'ours', base);
  const updated = eventContext(f.run('rev-parse', 'HEAD'), 'pull_request', base);
  assert.deepEqual(await resolveTarget(f.inputs(), updated), {...target, scannedSha: updated.sha});
});
test('GitHub Cloud matches HTTPS, SSH and SCP origin spellings for each event host', () => {
  for (const [host, sshUser] of [['github.com', 'git'], ['example-enterprise.ghe.com', 'example-enterprise']] as const) {
    for (const origin of [
      `https://${host}/example/repo.git`, `https://${host}:443/example/repo`,
      `https://${host.toUpperCase()}/Example/Repo.git/`,
      `${sshUser}@${host}:example/repo.git`, `${sshUser}@${host.toUpperCase()}:Example/Repo/`,
      `ssh://${sshUser}@${host}/example/repo`, `ssh://${sshUser}@${host.toUpperCase()}:22/Example/Repo.git/`,
    ]) {
      assert.equal(originMatches(origin, 'example/repo', `https://${host}`), true, origin);
    }
  }
});
test('target resolution checks the configured SSH origin against the triggering host and repository', async t => {
  const f = await fixture(t); const head = await f.change();
  const enterpriseEvent = {...f.event(head), serverUrl:'https://example-enterprise.ghe.com'};
  f.run('remote', 'set-url', 'origin', 'example-enterprise@example-enterprise.ghe.com:example/repo.git');
  const pr = await resolveTarget(f.inputs(), enterpriseEvent);
  assert.equal(pr.scannedSha, head); assert.equal(pr.publishable, true);
  assert.equal(pr.analysisRef, 'refs/pull/7/head'); assert.equal(pr.diffBase, f.base);
  const schedule = f.event(head, 'schedule');
  await assert.rejects(resolveTarget(f.inputs({scope:'repository'}), schedule), /origin does not match/);

  f.run('remote', 'set-url', 'origin', 'ssh://git@ssh.github.com:443/example/repo.git');
  const target = await resolveTarget(f.inputs({scope:'repository'}), schedule);
  assert.equal(target.scannedSha, head); assert.equal(target.publishable, true);
  assert.equal(target.analysisRef, 'refs/heads/main');
  assert.equal(Object.hasOwn(target, 'diffBase'), false);
  await assert.rejects(resolveTarget(f.inputs(), enterpriseEvent), /origin does not match/);
  await assert.rejects(resolveTarget(f.inputs({scope:'repository'}), {...schedule, repository:'example/other'}), /origin does not match/);
});
test('every origin URL must identify the same repository', async t => {
  const f = await fixture(t);
  const add = (url: string) => f.run('config', '--add', 'remote.origin.url', url);
  const target = () => resolveTarget(f.inputs(), f.event(f.base));
  const current = 'git@github.com:example/repo.git';
  add(current);
  assert.equal((await target()).scannedSha, f.base);
  add('https://github.com/example/other.git');
  add('ssh://git@github.com/example/repo.git');
  await assert.rejects(target(), /origin does not match/);
  add('');
  add(current);
  if (f.run('remote', 'get-url', '--all', 'origin') === current)
    assert.equal((await target()).scannedSha, f.base);
  else await assert.rejects(target(), /origin does not match/);
});
test('a newline in a single fetch URL cannot masquerade as two matching origins', async t => {
  const f = await fixture(t);
  const url = 'https://github.com/example/repo.git';
  f.run('config', 'remote.origin.url', `${url}\n${url}`);
  await assert.rejects(resolveTarget(f.inputs(), f.event(f.base)), /origin does not match/);
});
test('checkout roots follow filesystem paths and retain trailing spaces', async t => {
  const f = await fixture(t);
  const workspace = await testDirectory(t);
  const checkout = join(workspace, 'selected ');
  f.run('worktree', 'add', '--detach', checkout, f.base);
  const alias = join(workspace, 'inside');
  await symlink(join(checkout, 'src'), alias);
  for (const input of ['', checkout, `${alias}/..`]) {
    const inputs = parseInputs(key => key === 'repository' ? input : '', checkout);
    const target = await resolveTarget(inputs, f.event(f.base, 'schedule'));
    assert.equal(target.repository, checkout);
  }
});
test('checkout aliases and Git worktrees reject a raw-byte sibling', {skip: process.platform !== 'linux'}, async t => {
  const f = await fixture(t, '\uFFFD');
  const workspace = dirname(f.path);
  const raw = Buffer.concat([Buffer.from(workspace + '/'), Buffer.from([0xff])]);
  const alias = join(workspace, 'selected');
  await mkdir(raw);
  await symlink(raw, alias);
  await assert.rejects(resolveTarget(f.inputs({repository: alias}), f.event(f.base)), /UTF-8/);
  await appendFile(join(f.path, '.git', 'config'), Buffer.concat([Buffer.from('[core]\nworktree = '), raw, Buffer.from('\n')]));
  await assert.rejects(resolveTarget(f.inputs(), f.event(f.base)), /checkout root/);
});
test('origins must match the event host, SSH endpoint and literal repository path', () => {
  for (const origin of ['https://ssh.github.com/example/repo.git', 'ssh://git@ssh.github.com:22/example/repo.git',
    'https://github.com:8443/example/repo.git', 'ssh://git@github.com:443/example/repo.git',
    'HTTPS://github.com/example/repo.git', 'SSH://git@github.com/example/repo.git',
    'https://github.com/other/%2e%2e/example/repo.git', 'https://github.com/example/repo.git?query',
    'https://github.com/example/repo.git#fragment', 'ssh://git:@github.com/example/repo.git',
    'https://github.com\\@elsewhere.invalid/../example/repo.git', 'https://github.com/example/re\tpo.git',
    'ssh://git@ssh.github.com:443/other/repo.git', 'ssh://other@ssh.github.com:443/example/repo.git',
    'ssh://git@github.com/other/../example/repo.git', 'ssh://git@github.com/other/%2e%2e/example/repo.git',
    'ssh://git@github.com/example/repo.git?query', 'ssh://git@github.com/example/repo.git#',
    'git@github.com:example/repo.git#suffix', 'git@github.com:example/repo.git?suffix',
    'git@github.com:other/../example/repo.git']) {
    assert.equal(originMatches(origin, 'example/repo', 'https://github.com'), false, origin);
  }
  assert.equal(originMatches('git@github.com:example/K', 'example/k', 'https://github.com'), false);
  for (const origin of ['https://github.com/example/repo.git', 'https://other-enterprise.ghe.com/example/repo.git',
    'other-enterprise@other-enterprise.ghe.com:example/repo.git', 'https://example-enterprise.ghe.com/other/repo.git',
    'example-enterprise@example-enterprise.ghe.com:other/repo.git']) {
    assert.equal(originMatches(origin, 'example/repo', 'https://example-enterprise.ghe.com'), false, origin);
  }
});
test('unsupported server URLs fail eligibility', () => {
  const event = eventContext();
  for (const serverUrl of ['', 'https://github.example.invalid', 'http://example-enterprise.ghe.com',
    'https://ghe.com', 'https://example-enterprise.ghe.com.example.invalid', 'https://example-enterprise-ghe.com']) {
    assert.throws(() => validateEvent({...event, serverUrl}), /supports GitHub.com and GitHub Enterprise Cloud/, serverUrl);
  }
});
test('manual diff scans resolve an explicit base against the checked-out head', async t => {
  const f=await fixture(t);
  f.run('tag','scan-base');
  const head=await f.change();
  const target=await resolveTarget(f.inputs({scope:'diff','diff-base':'scan-base'}),f.event(head,'workflow_dispatch'));
  assert.equal(target.diffBase,f.base);
  assert.equal(target.scannedSha,head); assert.equal(target.emptyDiff,false);
});
test('large diffs are nonempty without collecting every changed pathname', async t => {
  const f = await fixture(t);
  const blob = f.run('rev-parse', `${f.base}:src/app.ts`);
  const entries = Array.from({length:20_000}, (_, index) =>
    `100644 blob ${blob}\tsrc-${String(index).padStart(5, '0')}-${'x'.repeat(210)}.ts\n`).join('');
  const tree = execFileSync('/usr/bin/git', ['mktree'], {
    cwd:f.path, env:gitEnvironment(), input:entries, encoding:'utf8',
  }).trim();
  const base = f.run('commit-tree', tree, '-p', f.base, '-m', 'Synthetic large diff base');
  const head = f.run('commit-tree', f.run('rev-parse', `${f.base}^{tree}`), '-p', base, '-m', 'Synthetic large diff head');
  f.run('reset', '--hard', head);
  const event = f.event(head);
  event.payload.pull_request!.base.sha = base;
  const target = await resolveTarget(f.inputs(), event);
  assert.equal(target.diffBase, base);
  assert.equal(target.scannedSha, head);
  assert.equal(target.emptyDiff, false);
});
test('a changed submodule commit is nonempty even when Git ignores the submodule', async t => {
  const f = await fixture(t);
  await writeFile(join(f.path, '.gitmodules'), '[submodule "lib"]\n\tpath = lib\n\turl = ../lib.git\n\tignore = all\n');
  await mkdir(join(f.path, 'lib'));
  f.run('add', '.gitmodules');
  f.run('update-index', '--add', '--cacheinfo', `160000,${f.base},lib`);
  f.run('commit', '-m', 'Add submodule');
  const base = f.run('rev-parse', 'HEAD');
  f.run('update-index', '--cacheinfo', `160000,${base},lib`);
  f.run('commit', '-m', 'Update submodule');
  const event = f.event(f.run('rev-parse', 'HEAD'));
  event.payload.pull_request!.base.sha = base;
  assert.equal((await resolveTarget(f.inputs(), event)).emptyDiff, false);
  await writeFile(join(f.path, 'lib/stray'), 'untracked');
  await assert.rejects(resolveTarget(f.inputs(), event), /local changes/);
});
test('scan paths must stay inside the checkout without traversing symlinks', async t => {
  const f=await fixture(t);
  const outside = await testDirectory(t);
  await writeFile(join(outside, 'app.ts'), 'external');
  await symlink(outside,join(f.path,'linked-src'));
  f.run('add','.'); f.run('commit','-m','linked source');
  const head=f.run('rev-parse','HEAD');
  const event=f.event(head,'schedule');
  await assert.rejects(resolveTarget({...f.inputs({scope:'repository'}),paths:[outside]},event),/escapes the repository/);
  await assert.rejects(resolveTarget(f.inputs({scope:'repository',paths:'linked-src/app.ts'}),event),/must not traverse symlinks/);
});
test('wrong checkout, local changes, missing diff base and option revisions are refused',async t=>{
  const f=await fixture(t); const head=await f.change();
  await assert.rejects(resolveTarget(f.inputs(),f.event(f.base)),/must check out/);
  await assert.rejects(resolveTarget(f.inputs({scope:'repository'}),f.event(f.base,'schedule')),/HEAD must match GITHUB_SHA/);
  await assert.rejects(resolveTarget(f.inputs(),f.event(head,'workflow_dispatch')),/diff-base is required/);
  await assert.rejects(resolveTarget(f.inputs({scope:'diff','diff-base':'--help'}),f.event(head)),/Git rev-parse failed/);
  await writeFile(join(f.path,'src/app.ts'),'dirty');
  await assert.rejects(resolveTarget(f.inputs(),f.event(head)),/local changes/);
  await assert.rejects(resolveTarget(f.inputs({scope:'repository'}),f.event(head,'schedule')),/local changes/);
});
test('forks and privileged events fail eligibility',()=>{
  const event=eventContext();
  event.payload.pull_request!.head.repo.full_name='fork/repo'; assert.throws(()=>validateEvent(event),/Fork PR/);
  for(const eventName of ['pull_request_target','workflow_run','merge_group']) assert.throws(()=>validateEvent({...event,eventName}),/Unsupported event/);
});
test('enterprise checkouts reject persisted credentials without revealing their values', async t => {
  const f = await fixture(t);
  const event = {...f.event(f.base), serverUrl:'https://example-enterprise.ghe.com'};
  f.run('remote', 'set-url', 'origin', `${event.serverUrl}/example/repo.git`);
  const key = `http.${event.serverUrl}/.extraheader`;
  f.run('config', key, 'AUTHORIZATION: bearer CANARY');
  const rejects = (reason: RegExp) => assert.rejects(resolveTarget(f.inputs(), event),
    error => reason.test(String(error)) && !String(error).includes('CANARY'));
  await rejects(/persist-credentials/);
  f.run('config', '--unset', key);
  for (const origin of ['https://CANARY@example-enterprise.ghe.com/example/repo.git',
    'https://example-enterprise:CANARY@example-enterprise.ghe.com/example/repo.git',
    'ssh://example-enterprise:CANARY@example-enterprise.ghe.com/example/repo.git']) {
    f.run('remote', 'set-url', 'origin', origin);
    await rejects(/origin/);
  }
});
test('worktree configuration is optional and clean linked checkouts are accepted', async t => {
  const f = await fixture(t);
  f.run('config', 'extensions.worktreeConfig', 'true');
  assert.equal((await resolveTarget(f.inputs(), f.event(f.base))).scannedSha, f.base);
  const root = await testDirectory(t);
  const checkout = join(root, 'checkout');
  f.run('worktree', 'add', '--detach', checkout, f.base);
  f.run('-C', checkout, 'config', '--worktree', 'core.editor', 'synthetic-editor');
  const inputs = {...f.inputs({scope:'repository'}), repository:checkout};
  const target = await resolveTarget(inputs, f.event(f.base, 'schedule'));
  assert.equal(target.repository, await realpath(checkout));
  assert.equal(target.scannedSha, f.base);
  for (const [key, value] of [
    ['http.https://github.com/.extraheader', 'AUTHORIZATION: bearer synthetic-worktree-key'],
    ['include.path', join(f.path, 'synthetic-external-config')],
  ] as const) {
    f.run('-C', checkout, 'config', '--worktree', key, value);
    await assert.rejects(resolveTarget(inputs, f.event(f.base, 'schedule')), /persist-credentials/);
    f.run('-C', checkout, 'config', '--worktree', '--unset', key);
  }
});

test('selected paths require literal filesystem entries without glob expansion', async t => {
  const f = await fixture(t);
  const paths = ['src/[slug]/page*?.tsx'];
  for (const path of [...paths, 'src/s/page.tsx']) {
    await mkdir(dirname(join(f.path, path)), {recursive:true});
    await writeFile(join(f.path, path), 'export const synthetic = 1;\n');
  }
  f.run('add', '.'); f.run('commit', '-m', 'Synthetic literal paths');
  const head = f.run('rev-parse', 'HEAD');
  const event = f.event(head, 'schedule');
  const target = await resolveTarget(f.inputs({scope:'repository', paths:[...paths, 'src/[slug]'].join('\n')}), event);
  assert.equal(target.scannedSha, head);
  await assert.rejects(resolveTarget(f.inputs({scope:'repository', paths:'src/[sl]/page.tsx'}), event), /ENOENT/);
  await assert.rejects(resolveTarget(f.inputs({scope:'repository', paths:'src/*.ts'}), event), /ENOENT/);
});

test('pull request context requires immutable string revisions and a positive number', () => {
  const event = eventContext();
  const pr = event.payload.pull_request!;
  assert.deepEqual(validateEvent(event), {head: event.sha, base: event.sha, number: 7});
  for (const fields of [{number: 0}, {head: {...pr.head, sha: [event.sha]}}])
    assert.throws(() => validateEvent({...event, payload: {pull_request: {...pr, ...fields}}}), /immutable revisions/);
});
