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

test('an exact fit keeps the whole finding, and a smaller budget counts it as omitted', () => {
  const finding = {severity:'low', title:'Finding', summary:'� & 😀'.repeat(100)} as const;
  const findings = [finding];
  const full = summarize({findings});
  const bytes = Buffer.byteLength(full);
  assert.ok(full.includes('� &amp; 😀'.repeat(100) + '</pre>'));
  assert.equal(summarize({findings}, {}, bytes), full);
  const short = summarize({findings}, {}, bytes - 1);
  assert.ok(Buffer.byteLength(short) < bytes);
  assert.match(short, /Omitted from this summary:.*findings: 1/);
  assert.doesNotMatch(short, /<h3>/);

  const smaller = {...finding, title:'Smaller', summary:'Details'};
  const mixed = summarize({findings:[finding, smaller]}, {}, bytes - 1);
  assert.ok(mixed.includes('<h3>LOW: Smaller</h3>'));
  assert.match(mixed, /Omitted from this summary:.*findings: 1/);
});

test('oversized scope limitations leave room for diagnostics, findings and report guidance', () => {
  const scopeLimitations = Array<string>(60).fill('&'.repeat(4000));
  const summary = summarize({
    scanStatus:'failed', scopeLimitations, errors:Array(11).fill('Synthetic failure'),
    findings:[{severity:'high', title:'Finding', summary:'Details'}],
  });
  const notes = summary.split('\n').filter(line => line.startsWith('- '));
  assert.ok(Buffer.byteLength(summary) <= 1024 * 1024);
  assert.ok(notes.length > 0 && notes.length < 60);
  assert.ok(notes.every(line => line === '- ' + '&amp;'.repeat(4000)));
  assert.ok(summary.includes(`scope limitations: ${60 - notes.length}`));
  assert.ok(summary.includes('diagnostics: 1'));
  assert.ok(summary.includes('<pre>Synthetic failure</pre>'));
  assert.ok(summary.includes('<h3>HIGH: Finding</h3>'));
  assert.match(summary, /action logs.*sarif-upload-ready/);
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
