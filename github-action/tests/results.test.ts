import { test, type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import fs, { chmod, cp, readFile, writeFile, rm, symlink, link, rename } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { join, relative } from 'node:path';
import { execFileSync } from 'node:child_process';
import { analyzeResults, readReportFile, type ResultOptions } from '../src/results.ts';
import { formatEstimatedCost } from '../src/reporting.ts';
import { collectReports } from '../src/artifacts.ts';
import { testDirectory, scanFixture } from './fixtures.ts';

const scannedSha = 'a'.repeat(40);

async function fixture(t: TestContext) {
  const root = await testDirectory(t);
  const value = await scanFixture(root, scannedSha);
  await writeFile(join(root, 'scan-manifest.json'), JSON.stringify(value.manifest));
  for (const name of ['findings.json', 'coverage.json'])
    await cp(new URL(`../../plugins/codex-security/examples/legacy-completed-scan/${name}`, import.meta.url), join(root, name));
  const analyze = (overrides: Partial<ResultOptions> = {}) => analyzeResults({
    resultsDirectory: root, scannedSha, exitCode: 0, publishable: true,
    stdout: JSON.stringify(value), ...overrides,
  });
  return {root, value, analyze};
}

test('usage and estimated cost are independent measurements', async t => {
  const {value, analyze} = await fixture(t);
  const usage = {input_tokens: 1200, cached_input_tokens: 200, output_tokens: 50};
  const range = {min: 0.125, max: 0.25, context: 'unknown'};
  Object.assign(value, {turn: {usage}, cost: {estimatedUsd: 0.125, estimatedUsdRange: range}});
  const priced = await analyze();
  assert.deepEqual(priced.usage, usage);
  assert.equal(priced.estimatedCost, 0.125);
  assert.deepEqual(priced.estimatedCostRange, range);

  const zero = {input_tokens: 0, cached_input_tokens: 0, output_tokens: 0};
  for (const measurement of [usage, zero, null]) {
    Object.assign(value, {turn: {usage: measurement}, cost: null});
    const unpriced = await analyze();
    assert.equal(unpriced.scanStatus, 'completed');
    assert.deepEqual(unpriced.usage, measurement ?? undefined);
    assert.equal(unpriced.estimatedCost, undefined);
  }
});

test('rounded, open and malformed price ranges use the available estimate', async t => {
  const {value, analyze} = await fixture(t);
  for (const [max, expected] of [
    [0.125001, '$0.1250'],
    [null, '$0.1250 (upper estimate unavailable)'],
    [undefined, '$0.1000'],
  ] as const) {
    Object.assign(value, {cost: {estimatedUsd: 0.1, estimatedUsdRange: {min: 0.125, max}}});
    assert.equal(formatEstimatedCost(await analyze()), expected);
  }
});

test('unusable token counts do not replace an independent estimate', async t => {
  const {value, analyze} = await fixture(t);
  for (const usage of [
    {output_tokens: 2, cached_input_tokens: 0},
    {input_tokens: 4, output_tokens: -1, cached_input_tokens: 0},
    {input_tokens: 4, output_tokens: 2},
    {input_tokens: 4, output_tokens: 2, cached_input_tokens: null},
    {input_tokens: 4, output_tokens: 2, cached_input_tokens: 5},
    {input_tokens: 4, output_tokens: 2, cached_input_tokens: '1'},
  ]) {
    Object.assign(value, {turn: {usage}, cost: {estimatedUsd: 0.125}});
    const result = await analyze();
    assert.equal(result.usage, undefined);
    assert.equal(result.estimatedCost, 0.125);
  }
});

test('annotations use the CLI finding and prefer its root control over an earlier entry point', async t => {
  const {value, analyze} = await fixture(t);
  const [finding] = value.findings.findings;
  assert.ok(finding);
  finding.title = 'Title from the CLI result';
  finding.locations = [
    {role: 'entrypoint', path: 'src/route.ts', startLine: 7},
    {role: 'root_control', path: 'src/validation.ts', startLine: 30, endLine: 32},
  ];
  const {findings: [annotation]} = await analyze();
  assert.ok(annotation);
  assert.equal(annotation.title, 'Title from the CLI result');
  assert.equal(annotation.path, 'src/validation.ts');
  assert.equal(annotation.startLine, 30);
  assert.equal(annotation.endLine, 32);
});

test('a diff report must match the requested head even if its revision matches', async t => {
  const {value, analyze} = await fixture(t);
  const diffBase = 'c'.repeat(40);
  value.manifest.scan.target = {kind: 'git_diff', revision: scannedSha, headRevision: 'b'.repeat(40), baseRevision: diffBase};
  const result = await analyze({diffBase});
  assert.equal(result.scanStatus, 'failed');
  assert.equal(result.paths.jsonPath, '');
  assert.equal(result.sarifUploadReady, false);
  assert.match(result.errors.join('\n'), /revision does not match/);

  value.manifest.scan.target.headRevision = scannedSha;
  assert.equal((await analyze({diffBase})).scanStatus, 'completed');
  assert.equal((await analyze()).scanStatus, 'failed');
  assert.equal((await analyze({diffBase: 'd'.repeat(40)})).scanStatus, 'failed');
});

test('required reports must match the CLI scan and parse as JSON', async t => {
  const {root, value, analyze} = await fixture(t);
  const {scan} = value.manifest;
  const result = await analyze();
  for (const [name, contents] of [
    ['findings.json', '{"findings":['],
    ['findings.json', JSON.stringify({...value.findings, scanId: 'different'})],
    ['findings.json', JSON.stringify({...value.findings, findings: []})],
    ['findings.json', JSON.stringify({...value.findings, findings: [
      {...value.findings.findings[0], occurrenceId: 'stale'},
    ]})],
    ['findings.json', JSON.stringify({...value.findings, findings: [
      {...value.findings.findings[0], severity: {level: 'critical'}},
    ]})],
    ['findings.json', JSON.stringify({...value.findings, findings: [
      {...value.findings.findings[0], locations: [{path: 'other.py', startLine: 1}]},
    ]})],
    ['findings.json', JSON.stringify({...value.findings, findings: [null]})],
    ['findings.json', JSON.stringify({...value.findings, findings: [
      {...value.findings.findings[0], locations: [{path: '../secret', startLine: 1}]},
    ]})],
    ['coverage.json', JSON.stringify({...value.coverage, scanId: 'different'})],
    ['scan-manifest.json', JSON.stringify({scan: {...scan, status: 'failed'}})],
    ['scan-manifest.json', JSON.stringify({scan: {...scan, target: {...scan.target, revision: 'different'}}})],
    ['coverage.json', Buffer.from(JSON.stringify({...value.coverage, includePaths: ['café']}), 'latin1')],
    ['scan-manifest.json', '{}'],
  ] as const) {
    const file = join(root, name);
    const original = await readFile(file);
    await writeFile(file, contents);
    await assert.rejects(collectReports(result), new RegExp(name));
    await writeFile(file, original);
  }
});

test('report collection preserves credential-shaped diagnostic bytes', async t => {
  const {root, value, analyze} = await fixture(t);
  const report = structuredClone(value.findings);
  assert.ok(report.findings[0]);
  report.findings[0].summary = 'Synthetic diagnostic: sk-test/secret+value';
  const bytes = Buffer.from(JSON.stringify(report));
  await writeFile(join(root, 'findings.json'), bytes);
  assert.deepEqual((await collectReports(await analyze())).get('findings.json'), bytes);
});

test('termination without a success or policy exit retains findings but blocks publication', async t => {
  const {value, analyze} = await fixture(t);
  const [finding] = value.findings.findings;
  assert.ok(finding);
  value.findings.findings = ['high', 'low', 'high'].map((level, i) =>
    ({...finding, occurrenceId: `occ-${i}`, severity: {...finding.severity, level}}));
  for (const exitCode of [130, null]) {
    const result = await analyze({exitCode});
    assert.equal(result.policyStatus, 'not-evaluated');
    assert.equal(result.sarifUploadReady, false);
    assert.deepEqual(result.counts, {critical: 0, high: 2, medium: 0, low: 1, informational: 0});
  }
});

test('a failure envelope takes precedence over retained fields even at exit zero', async t => {
  const {value, analyze} = await fixture(t);
  Object.assign(value, {status: 'failed', message: 'Synthetic runtime failure.'});
  const result = await analyze();
  assert.equal(result.scanStatus, 'failed');
  assert.equal(result.sarifUploadReady, false);
  assert.equal(result.paths.jsonPath, '');
  assert.deepEqual(result.errors, ['Synthetic runtime failure.']);
});

test('Missing or mismatched SARIF is omitted without changing the scan or policy outcome', async t => {
  const {value, analyze} = await fixture(t);
  const sarif = JSON.parse(await readFile(value.sarifPath, 'utf8'));
  const [run] = sarif.runs;
  const [hit] = run.results;
  const properties = {...run.properties, codexSecurityScanId: value.manifest.scan.id};
  for (const runs of [
    undefined,
    [{...run, automationDetails: undefined}],
    [run, {...run, automationDetails: {id: 'another-scan'}, results: []}],
    [run, {...run, automationDetails: undefined, properties: {codexSecurityScanId: 'another-scan'}, results: []}],
    [{...run, properties, automationDetails: {id: 'another-scan'}}],
    [{...run, properties: {...properties, codexSecurityScanId: 'another-scan'}}],
    [{...run, properties: {...properties, codexSecurityScanId: null}}],
    [{...run, properties: {...properties, codexSecurityTargetKind: 'git_diff'}}],
    ...[{}, [null], [{executionSuccessful: true}, {executionSuccessful: false}]].map(invocations => [{...run, invocations}]),
    [{...run, tool: {driver: {...run.tool.driver, rules: [{id: 'other'}]}}}],
    [{...run, versionControlProvenance: [...run.versionControlProvenance, {revisionId: 'b'.repeat(40)}]}],
    [{...run, properties: undefined, results: [{message: hit.message, properties: {occurrenceId: 'stale'}}]}],
    ...[undefined, [], [hit, hit], [{message: hit.message}], [{...hit, ruleId: 'stale'}],
      [{...hit, properties: {...hit.properties, occurrenceId: 'stale'}}],
      [{...hit, properties: {...hit.properties, findingId: 'stale'}}],
      [{...hit, properties: {...hit.properties, severity: 'low'}}],
      [{...hit, locations: [location('other.py')]}],
      [{...hit, locations: [{physicalLocation: {region: {startLine: 9}}}]}],
      [{...hit, partialFingerprints: {'codexSecurity/v1': 'stale'}}],
    ].map(results => [{...run, results}]),
  ]) {
    const input = runs && JSON.stringify({...sarif, runs});
    if (input) await writeFile(value.sarifPath, input);
    else await rm(value.sarifPath);
    const result = await analyze({exitCode: input ? 1 : 0});
    assert.equal(result.scanStatus, 'completed');
    assert.equal(result.policyStatus, input ? 'failed' : 'passed');
    assert.equal(result.reportStatus, 'partial');
    assert.equal(result.sarifUploadReady, false);
    assert.equal(result.paths.sarifPath, '');
    assert.equal(result.counts?.high, 1);
    assert.match(result.errors.join('\n'), /SARIF upload withheld/);
    const reports = await collectReports(result);
    assert.ok(reports.has('findings.json'));
    assert.ok(!reports.has('exports/results.sarif'));
    if (input) assert.equal(await readFile(value.sarifPath, 'utf8'), input);
  }
});

test('non-publishable checkouts retain reports without enabling upload', async t => {
  const {analyze} = await fixture(t);
  const result = await analyze({publishable: false});
  assert.equal(result.reportStatus, 'ready');
  assert.equal(result.sarifUploadReady, false);
});

test('unusable CLI output cannot publish counts from leftover reports', async t => {
  const {value, analyze} = await fixture(t);
  const {findings, coverage, manifest: {scan}} = value;
  const [first] = findings.findings;
  const invalidFindings = [
    {severity: null}, {severity: {level: 'urgent'}}, {severity: {level: 'constructor'}},
    {title: 1}, {summary: {}}, {locations: [null]},
  ];
  for (const output of [
    '', null,
    {...value, status: 'failed'},
    {...value, status: 'failed', message: {}},
    {...value, findings: {...findings, scanId: 'different'}},
    {...value, coverage: {...coverage, scanId: 'different'}},
    {...value, manifest: {scan: {...scan, id: ''}}, findings: {...findings, scanId: ''}, coverage: {...coverage, scanId: ''}},
    {...value, findings: {...findings, findings: null}},
    ...invalidFindings.map(change => ({...value, findings: {...findings, findings: [first, {...first, ...change}]}})),
    ...[{}, [false], 'warning'].map(warnings => ({...value, warnings})),
    {...value, coverage: null},
    {...value, manifest: {scan: null}},
    {...value, scanDir: join(value.scanDir, '..')},
  ]) {
    const result = await analyze({stdout: output === '' ? '' : JSON.stringify(output)});
    assert.equal(result.scanStatus, 'failed');
    assert.equal(result.policyStatus, 'not-evaluated');
    assert.equal(result.sarifUploadReady, false);
    assert.deepEqual(result.findings, []);
    assert.equal(result.counts, undefined);
    assert.ok(result.errors.length > 0);
  }
});

test('a valid SARIF file outside the private report directory cannot be published', async t => {
  const {value, analyze} = await fixture(t);
  value.sarifPath = (await fixture(t)).value.sarifPath;
  assert.equal((await analyze()).paths.sarifPath, '');
});

test('unsafe source locations cannot reach annotations or published results', async t => {
  const {value, analyze} = await fixture(t);
  const source = value.findings.findings[0]?.locations[0];
  assert.ok(source);
  for (const path of ['../secret', '/etc/passwd', 'https://example.com/source', 'a\\b', 'C:/source.ts', 'C:source.ts']) {
    source.path = path;
    const result = await analyze();
    assert.equal(result.scanStatus, 'failed', path);
    assert.equal(result.sarifUploadReady, false);
    assert.equal(result.findings[0]?.path, undefined);
  }
});

test('safe reader rejects linked and special files and traversal to existing reports', async t => {
  const root = await testDirectory(t);
  const outside = await testDirectory(t);
  const path = join(root, 'findings.json');
  const target = join(outside, 'results.sarif');
  await writeFile(target, 'outside');
  // @ts-expect-error Unrecognized filenames must also be rejected at runtime.
  await assert.rejects(readReportFile(root, relative(root, target)), /Unsupported report filename/);
  for (const create of [symlink, link]) {
    await create(target, path);
    await assert.rejects(readReportFile(root, 'findings.json'), /regular file without links/);
    await rm(path);
  }
  execFileSync('mkfifo', [path]);
  await assert.rejects(readReportFile(root, 'findings.json'), /regular file without links/);
  await symlink(outside, join(root, 'exports'));
  await assert.rejects(readReportFile(root, 'exports/results.sarif'), /directory contains a symlink/);
});

test('safe reader accepts regular reports larger than the removed Action-only limit', async t => {
  const root = await testDirectory(t);
  const bytes = Buffer.alloc(16 * 1024 * 1024 + 1, ' ');
  await writeFile(join(root, 'findings.json'), bytes);
  assert.equal((await readReportFile(root, 'findings.json')).length, bytes.length);
});

function location(uri: string) {
  return {physicalLocation: {artifactLocation: {uri}}};
}

test('legacy message IDs and omitted results still require the JSON finding count', async t => {
  const {root, value, analyze} = await fixture(t);
  const tool = {driver: {name: 'Codex Security', globalMessageStrings: {issue: {text: 'Issue in {0}'}}}};
  const hit = {message: {id: 'issue', arguments: ['src/extract.py']}};
  const occurrenceId = value.findings.findings[0]?.occurrenceId;
  for (const findings of [value.findings.findings, []]) {
    value.findings.findings = findings;
    await writeFile(join(root, 'findings.json'), JSON.stringify(value.findings));
    for (const results of [undefined, [], [hit], [{...hit, properties: {occurrenceId}}]]) {
      const bytes = Buffer.from(JSON.stringify({version: '2.1.0', runs: [{tool, results}]}));
      await writeFile(value.sarifPath, bytes);
      const result = await analyze();
      const matches = findings.length === (results?.length ?? 0);
      assert.equal(result.sarifUploadReady, matches);
      assert.deepEqual((await collectReports(result)).get('exports/results.sarif'), matches ? bytes : undefined);
    }
  }
});

test('schema 1.0 requires complete JSON finding identities for SARIF upload', async t => {
  const {root, value, analyze} = await fixture(t);
  const [finding] = value.findings.findings;
  assert.ok(finding);
  Reflect.deleteProperty(finding, 'occurrenceId');
  await writeFile(join(root, 'findings.json'), JSON.stringify(value.findings));
  const result = await analyze();
  assert.equal(result.sarifUploadReady, false);
  assert.equal(result.scanStatus, 'completed');
  assert.ok((await collectReports(result)).has('findings.json'));
});

test('SARIF identities can be reordered across runs but cannot be repeated in place of another finding', async t => {
  const {root, value, analyze} = await fixture(t);
  const sarif = JSON.parse(await readFile(value.sarifPath, 'utf8'));
  const [run] = sarif.runs;
  const [hit] = run.results;
  const [first] = value.findings.findings;
  assert.ok(first);
  value.findings.findings.push({...first, occurrenceId: 'second'});
  await writeFile(join(root, 'findings.json'), JSON.stringify(value.findings));
  const second = {...hit, properties: {...hit.properties, occurrenceId: 'second'}};
  run.invocations = [{executionSuccessful: true}];
  for (const other of [second, hit]) {
    const runs = [{...run, versionControlProvenance: undefined, results: [other]}, run];
    await writeFile(value.sarifPath, JSON.stringify({...sarif, runs}));
    const result = await analyze();
    assert.equal(result.sarifUploadReady, other === second);
    assert.equal((await collectReports(result)).has('exports/results.sarif'), other === second);
  }
});

test('invalid SARIF is omitted without changing a completed scan', async t => {
  const {value, analyze} = await fixture(t);
  const sarif = JSON.parse(await readFile(value.sarifPath, 'utf8'));
  const [run] = sarif.runs;
  run.properties.codexSecurityScanId = run.automationDetails.id;
  delete run.automationDetails;
  const current = JSON.stringify(sarif);
  const invalid = Buffer.from(current);
  invalid[invalid.indexOf('src/extract.py')] = 0xff;
  const withRun = (fields: object) => JSON.stringify({...sarif, runs: [{...run, ...fields}]});
  for (const report of [
    'null', '{}', '{"version":"2.1.0","runs":[]}', '{"version":"2.1.0","runs":[null]}',
    '{"version":"2.1.0","runs":[{}]}', invalid,
    JSON.stringify({...sarif, version: '1.0.0'}), withRun({tool: {driver: {name: ''}}}),
    current.replace('"uri":', '"uri":"first.py","uri":'),
    current.replace('"uri":', String.raw`"u\u0072i":"first.py","uri":`),
    withRun({externalPropertyFileReferences: {}}),
    ...['broken', null, [null], [{}], [{message: 'text'}], [{message: {markdown: 'only'}}],
      [{message: {id: 'issue', text: 1}}], [{message: {text: 'issue', arguments: [1]}}]]
      .map(results => withRun({results})),
    withRun({results: [{...run.results[0], relatedLocations: [location('%2e%2e/secret')]}]}),
    ...['https://example.invalid/source', 'file:/etc/passwd', 'C%3A/source.ts'].map(uri =>
      withRun({results: [{...run.results[0], locations: [location(uri)]}]})),
  ]) {
    await writeFile(value.sarifPath, report);
    const result = await analyze();
    assert.equal(result.scanStatus, 'completed');
    assert.equal(result.reportStatus, 'partial');
    assert.equal(result.paths.sarifPath, '');
    assert.equal(result.sarifUploadReady, false);
    assert.equal(result.sarifBytes, undefined);
    assert.match(result.errors.join('\n'), /unreadable or invalid/);
    if (report === invalid) {
      assert.equal(result.policyStatus, 'passed');
      assert.equal((await collectReports(result)).has('exports/results.sarif'), false);
    }
  }
});

test('accepted relative path spellings preserve findings and SARIF', async t => {
  const {value, analyze} = await fixture(t);
  const sarif = JSON.parse(await readFile(value.sarifPath, 'utf8'));
  const source = value.findings.findings[0]?.locations[0];
  assert.ok(source);
  for (const path of ['./src/extract.py', 'src//extract.py', 'module:handler.ts']) {
    source.path = path;
    const locations = [location(path.replaceAll(':', '%3A'))];
    sarif.runs[0].results[0].locations = locations;
    await writeFile(value.sarifPath, JSON.stringify(sarif));
    const result = await analyze();
    assert.equal(result.findings[0]?.path, path);
    assert.equal(result.sarifUploadReady, true);
  }
});

test('SARIF preparation stages migrated bytes and preserves current exports', async t => {
  const {value, analyze} = await fixture(t);
  const expected = JSON.parse(await readFile(value.sarifPath, 'utf8'));
  assert.ok(expected.runs[0].automationDetails.id);
  for (const run of expected.runs) {
    run.properties.codexSecurityScanId = run.automationDetails.id;
    delete run.automationDetails;
  }
  const result = await analyze();
  const bytes = await readFile(result.paths.sarifPath);
  assert.deepEqual(JSON.parse(bytes.toString()), expected);
  await writeFile(value.sarifPath, 'replacement from a different scan');
  assert.deepEqual((await collectReports(result)).get('exports/results.sarif'), bytes);
  const current = JSON.stringify({...expected, properties: {note: String.raw`"one": "two": \\ \"`}}, null, 2);
  // Reprocessing a categorized export must preserve the original scan ID.
  expected.runs[0].automationDetails = {id: 'workflow-category/'};
  await writeFile(value.sarifPath, JSON.stringify(expected));
  assert.equal((await analyze()).sarifUploadReady, true);
  assert.deepEqual(await readFile(value.sarifPath), bytes);
  await writeFile(value.sarifPath, current);
  await chmod(value.sarifPath, 0o400);
  assert.equal((await analyze()).sarifUploadReady, true);
  assert.equal(await readFile(value.sarifPath, 'utf8'), current);
});

test('read-only fallback accepts only write permission errors and cannot migrate SARIF', async t => {
  const {root, value, analyze} = await fixture(t);
  const legacy = await readFile(value.sarifPath);
  const {sarifBytes} = await analyze();
  assert.ok(sarifBytes);

  const {mock} = t.mock.method(fs, 'open');
  syncBuiltinESMExports();
  t.after(() => { mock.restore(); syncBuiltinESMExports(); });
  const deny = (error: unknown) => mock.mockImplementationOnce(async () => { throw error; });

  const errno = (code: string) => Object.assign(new Error(), {code});
  for (const error of [null, {code: 'EACCES'}, errno('EIO')]) {
    deny(error);
    assert.equal((await analyze()).sarifUploadReady, false);
  }
  for (const code of ['EACCES', 'EPERM', 'EROFS']) {
    const error = errno(code);
    deny(error);
    await assert.rejects(readReportFile(root, 'exports/results.sarif'), reason => reason === error);
    deny(error);
    assert.deepEqual((await analyze()).sarifBytes, sarifBytes);
    assert.equal(mock.calls.at(-1)?.arguments[1], fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK | fs.constants.O_RDONLY);
  }
  await writeFile(value.sarifPath, legacy);
  deny(errno('EROFS'));
  assert.equal((await analyze()).sarifUploadReady, false);
  assert.deepEqual(await readFile(value.sarifPath), legacy);
});

test('SARIF preparation never rewrites linked report files', async t => {
  const {root, value, analyze} = await fixture(t);
  const path = value.sarifPath;
  const target = join(root, 'original.sarif');
  const before = await readFile(path);
  await rename(path, target);
  for (const create of [symlink, link]) {
    await create(target, path);
    assert.equal((await analyze()).sarifUploadReady, false);
    assert.deepEqual(await readFile(target), before);
    await rm(path);
  }
});

test('review-based reports preserve manifest status and findings without a coverage file', async t => {
  const {value, root, analyze} = await fixture(t);
  await rm(join(root, 'coverage.json'));
  delete value.coverage;
  delete value.manifest.scan.coverageRef;
  value.manifest.scan.review = {excludedPaths: [], deferredCount: 2};
  Object.assign(value, {review: {excludedPaths: []}});
  assert.equal((await analyze()).deferredCount, 2);
  Object.assign(value, {review: {excludedPaths: [], deferredCount: 0}});
  for (const status of ['completed', 'failed', 'interrupted', 'canceled']) {
    value.manifest.scan.status = status;
    const result = await analyze();
    assert.equal(result.paths.coveragePath, '');
    assert.equal(result.deferredCount, 0);
    assert.equal(result.paths.manifestPath, join(root, 'scan-manifest.json'));
    assert.equal(result.findings.length, 1);
    assert.equal(result.scanStatus, status === 'completed' ? 'completed' : 'failed');
    assert.equal(result.policyStatus, status === 'completed' ? 'passed' : 'not-evaluated');
    assert.equal(result.sarifUploadReady, status === 'completed');
  }
});

test('invalid deferred counts stay unavailable without changing the severity policy', async t => {
  const {value, analyze} = await fixture(t);
  delete value.coverage;
  delete value.manifest.scan.coverageRef;
  for (const deferredCount of [-1, 0.5, Number.MAX_SAFE_INTEGER + 1, '2', '<b>0</b>']) {
    Object.assign(value, {review: {excludedPaths: [], deferredCount}});
    const result = await analyze({exitCode: 1});
    assert.equal(result.deferredCount, undefined);
    assert.equal(result.policyStatus, 'failed');
    assert.equal(result.scanStatus, 'completed');
  }
});
