import test from 'node:test';
import assert from 'node:assert/strict';
import { plain, resultSummary } from '../src/reporting.ts';
import { parseInputs } from '../src/inputs.ts';
import type { ScanResults } from '../src/results.ts';

function summarize(fields: Partial<ScanResults>, inputs: Record<string, string> = {}, maxBytes?: number) {
  const result: ScanResults = {
    scanStatus:'completed', policyStatus:'passed', reportStatus:'ready', sarifUploadReady:true,
    findings:[], errors:[], paths:{resultsDirectory:'', manifestPath:'', jsonPath:'', coveragePath:'', sarifPath:''},
    ...fields,
  };
  return resultSummary(result, parseInputs(name => inputs[name] ?? '', '/checkout'), {
    repository:'/checkout', scannedSha:'a'.repeat(40), analysisRef:'refs/heads/main', publishable:true, emptyDiff:false,
  }, undefined, maxBytes);
}

test('normalization removes controls while preserving the full diagnostic', () => {
  const detail = 'Synthetic diagnostic. '.repeat(400);
  assert.equal(plain('sk-test/\x01secret+value ' + detail), 'sk-test/secret+value ' + detail);
});

test('truncation drops only the first half of a split surrogate pair', () => {
  const prefix = 'a'.repeat(199);
  assert.equal(plain(prefix + '😀', 200), prefix);
  assert.equal(plain(prefix + '😀', 201), prefix + '😀');

  const unpaired = prefix + '\uD83D';
  assert.equal(plain(unpaired), unpaired);
  assert.equal(plain(unpaired, 200), unpaired);
  assert.equal(plain(unpaired + 'x', 200), unpaired);
});


test('the summary counts findings past its display limit', () => {
  const finding = {severity:'low', title:'Finding', summary:'Summary'} as const;
  assert.match(summarize({findings:Array(31).fill(finding)}), /1 additional finding is/);
  assert.match(summarize({findings:Array(32).fill(finding)}), /2 additional findings are/);
  for (const reportStatus of ['partial', 'failed'] as const) {
    assert.match(summarize({findings:Array(31).fill(finding), reportStatus}), /1 additional finding is omitted from this summary/);
  }
});

test('the summary byte limit keeps finding blocks and counts omitted findings', () => {
  const finding = {severity:'low', title:'Finding', summary:'A & B < C. 😀 '.repeat(100), path:'src/app.ts', startLine:1} as const;
  const findings = Array(31).fill(finding);
  const summary = summarize({findings}, {}, 58_000);
  assert.equal((summarize({findings}).match(/<h3>/g) ?? []).length, 30);
  const displayed = [...summary.matchAll(/<h3>/g)].length;

  assert.ok(Buffer.byteLength(summary) <= 58_000);
  assert.ok(displayed > 0 && displayed < 30);
  assert.equal([...summary.matchAll(/<pre>/g)].length, displayed);
  assert.equal([...summary.matchAll(/<\/pre>/g)].length, displayed);
  assert.ok(summary.includes('😀'));
  assert.ok(!summary.includes('\uFFFD'));
  assert.ok(summary.includes(`${findings.length - displayed} additional findings are available in the JSON/SARIF reports.`));
  assert.ok(summary.includes('Use the action outputs for full JSON and SARIF.'));
});

test('long scope notes leave room for the scan status and report guidance', () => {
  const scopeLimitations = Array.from({length:60}, () => '&'.repeat(4000));
  const summary = summarize({
    scanStatus:'failed', policyStatus:'not-evaluated', reportStatus:'partial', scopeLimitations,
    errors:Array(11).fill('Synthetic failure: ' + '&'.repeat(3900)),
    findings:[{severity:'high', title:'Important finding', summary:'Synthetic'}],
  });
  assert.ok(summary.includes('<pre>Synthetic failure: '));
  const notes = summary.split('\n').filter(line => line.startsWith('- '));

  assert.ok(Buffer.byteLength(summary) <= 1024 * 1024);
  assert.ok(summary.includes(`Scope limitations omitted from this summary: ${scopeLimitations.length - notes.length}.`));
  assert.ok(summary.includes('Diagnostics omitted from this summary: 1.'));
  assert.ok(summary.includes('HIGH: Important finding'));
  assert.ok(notes.length > 0 && notes.length < scopeLimitations.length);
  assert.ok(notes.every(line => line === `- ${'&amp;'.repeat(4000)}`));
  assert.ok(summary.includes('SARIF report is unavailable'));
  assert.ok(summary.includes('Scan execution failed.'));
  assert.ok(summary.includes('Check the action outputs for available reports.'));
});

test('the summary keeps the last finding when the complete report fits exactly', () => {
  const finding = {severity:'low', title:'Last finding', summary:'A & B 😀'} as const;
  const findings = [finding];
  const full = summarize({findings});
  const bytes = Buffer.byteLength(full);
  assert.ok(full.includes('<h3>LOW: Last finding</h3>'));
  assert.equal(summarize({findings}, {}, bytes), full);

  const large = {...finding, title:'Large finding', summary:'&'.repeat(1200)};
  const mixed = summarize({findings:[large, finding]}, {}, bytes + 100);
  assert.ok(mixed.includes('<h3>LOW: Last finding</h3>'));
  assert.ok(!mixed.includes('Large finding'));
  assert.ok(mixed.includes('1 additional finding is available'));
  assert.ok(Buffer.byteLength(mixed) <= bytes + 100);

  const short = summarize({findings}, {}, bytes - 1);
  assert.ok(Buffer.byteLength(short) < bytes);
  assert.ok(short.includes('1 additional finding is available in the JSON/SARIF reports.'));
  assert.ok(!short.includes('<h3>'));

  // The first finding fits, but needs to make room for the omission notice.
  const two = summarize({findings:[finding, finding]}, {}, bytes);
  assert.ok(Buffer.byteLength(two) <= bytes);
  assert.ok(two.includes('2 additional findings are available in the JSON/SARIF reports.'));
  assert.ok(!two.includes('<h3>'));
  assert.ok(two.includes('Use the action outputs for full JSON and SARIF.'));
});

test('HTML and multiline Markdown stay literal in each report field', () => {
  const title = '<img src="x"> @me\n\n![image](https://example.invalid)\r\n\r\n[link](url)';
  const summary = "line one\n\n</pre><script>_a_ *b* `c` ~~d~~ & 'x' \\";
  const report = summarize({
    findings: [{severity: 'high', title, summary, path: 'pkg/__init__.py', startLine: 1}],
    errors: ['*error*'], scopeLimitations: ['<limit>'],
  }, {paths: 'pkg/_entry_.py', model: 'model_name'});
  for (const literal of [
    '<h3>HIGH: &lt;img src=&quot;x&quot;&gt; &#64;me&#10;&#10;!&#91;image&#93;(https://example.invalid)&#13;&#10;&#13;&#10;&#91;link&#93;(url)</h3>',
    '<pre>line one&#10;&#10;&lt;/pre&gt;&lt;script&gt;&#95;a&#95; &#42;b&#42; &#96;c&#96; &#126;&#126;d&#126;&#126; &amp; &#39;x&#39; &#92;</pre>',
    '<code>pkg/&#95;&#95;init&#95;&#95;.py:1</code>',
    '<code>pkg/&#95;entry&#95;.py</code>', '<code>model&#95;name</code>', '<pre>&#42;error&#42;</pre>', '- &lt;limit&gt;',
  ]) assert.ok(report.includes(literal), literal);
  assert.doesNotMatch(report, /<img|<script/);
});

test('summary shows configured provider, measured tokens and available cost estimates', () => {
  const usage = {input_tokens:1200,cached_input_tokens:200,output_tokens:50};
  for (const [metrics, expected] of [
    [{usage, estimatedCost:0.125}, '1,200 input (200 cached) · 50 output · **Estimated cost:** $0.1250'],
    [{usage, estimatedCost:0.125, estimatedCostRange:{min:0.125,max:0.25}}, '1,200 input (200 cached) · 50 output · **Estimated cost:** $0.1250–$0.2500'],
    [{usage, estimatedCost:0.125, estimatedCostRange:{min:0.125,max:null}}, '1,200 input (200 cached) · 50 output · **Estimated cost:** $0.1250 (upper estimate unavailable)'],
    [{usage}, '1,200 input (200 cached) · 50 output · **Estimated cost:** unavailable'],
    [{usage:{input_tokens:0,cached_input_tokens:0,output_tokens:0},estimatedCost:0,estimatedCostRange:{min:0,max:0}}, '0 input (0 cached) · 0 output · **Estimated cost:** $0.0000'],
    [{}, 'unavailable · **Estimated cost:** unavailable'],
  ] as const) {
    const summary = summarize(metrics, {provider:'amazon-bedrock'});
    assert.ok(summary.includes('**Configured provider:** <code>amazon-bedrock</code>'));
    assert.ok(summary.includes(`**Tokens:** ${expected}`));
  }
});
