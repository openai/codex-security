import test from 'node:test';
import assert from 'node:assert/strict';
import { plain, resultSummary } from '../src/reporting.ts';
import { parseInputs } from '../src/inputs.ts';
import type { ScanResults } from '../src/results.ts';

function summarize(fields: Partial<ScanResults>, inputs: Record<string, string> = {}) {
  const result: ScanResults = {
    scanStatus:'completed', policyStatus:'passed', reportStatus:'ready', sarifUploadReady:true,
    findings:[], errors:[], paths:{resultsDirectory:'', manifestPath:'', jsonPath:'', coveragePath:'', sarifPath:''},
    ...fields,
  };
  const summary = resultSummary(result, parseInputs(name => inputs[name] ?? '', '/checkout'), {
    repository:'/checkout', scannedSha:'a'.repeat(40), analysisRef:'refs/heads/main', publishable:true, emptyDiff:false,
  });
  assert.ok(Buffer.byteLength(summary) <= 58_000);
  return summary;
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

test('the job summary keeps long lists of submodule names intact', () => {
  const paths = Array.from({length: 80}, (_, i) => `vendor/${'a'.repeat(48)}/lib-${i}`);
  const note = `Changes inside submodules were not reviewed: ${paths.join(', ')}.`;
  assert.ok(note.length > 4000);
  assert.ok(summarize({scopeLimitations:[note]}).includes(note));
  const tooLong = summarize({scopeLimitations:[note.repeat(16)]});
  assert.doesNotMatch(tooLong, /vendor\//);
  assert.match(tooLong, /Omitted from this summary:.*scope limitations: 1/);
});

test('an exact byte fit keeps the whole scope note, and a larger one is counted as omitted', () => {
  const limitations = Array<string>(14).fill('x'.repeat(4000));
  const render = (last: string) => summarize({scopeLimitations: [...limitations, last]});
  const fill = 'x'.repeat(58_000 - Buffer.byteLength(render('😀')));
  const exact = render(fill + '😀');
  assert.equal(Buffer.byteLength(exact), 58_000);
  assert.ok(exact.includes(fill + '😀'));
  assert.doesNotMatch(exact, /Omitted from this summary/);
  const larger = render(fill + '😀x');
  assert.doesNotMatch(larger, /😀/);
  assert.match(larger, /Omitted from this summary:.*scope limitations: 1/);
  assert.ok(larger.includes('Use the action outputs'));
  const full = [...limitations, fill + '😀'];
  const failure = summarize({scopeLimitations: full, scanStatus:'failed', reportStatus:'partial'});
  assert.match(failure, /Scope limitations.*SARIF report is unavailable.*Scan execution failed/s);
  assert.match(failure, /Omitted from this summary:.*scope limitations: 1/);
  const crowded = summarize({scopeLimitations: [...full, 'one more']});
  assert.match(crowded, /Omitted from this summary:.*scope limitations: 2/);
});

test('long multibyte findings keep complete blocks and count every omission', () => {
  const finding = {severity:'high', title:'Finding', summary:'&😀'.repeat(360)} as const;
  const summary = summarize({findings:Array(31).fill(finding), deferredCount:2});
  const shown = summary.split('<h3>').length - 1;
  assert.ok(shown > 0 && shown < 30);
  assert.equal(summary.split('</pre>').length - 1, shown);
  assert.ok(summary.includes('**Deferred review items:** 2'));
  assert.ok(summary.includes(`Omitted from this summary:** findings: ${31 - shown}`));
  assert.ok(summary.includes('Use the action outputs'));
});

test('crowded summaries retain scope, diagnostics and the highest-severity findings in order', () => {
  const note = 'n'.repeat(4000);
  const finding = {severity:'high', title:'Finding', summary:'x'.repeat(1200)} as const;
  const summary = summarize({
    scopeLimitations:Array(13).fill(note), errors:['Diagnostic'],
    findings:[...Array(29).fill(finding), {severity:'low', title:'Short', summary:'Fits'}],
  });
  assert.equal(summary.split(note).length - 1, 13);
  assert.match(summary, /Deferred review items.*Scope limitations.*<pre>Diagnostic<\/pre>.*<h3>HIGH: Finding/s);
  assert.doesNotMatch(summary, /LOW: Short/);
  assert.match(summary, /Omitted from this summary:\*\* findings: [1-9]/);
});

test('the summary counts findings and diagnostics past their display limits', () => {
  const finding = {severity:'low', title:'Finding', summary:'Summary'} as const;
  const summary = summarize({findings:Array(32).fill(finding), errors:Array(11).fill('Warning')});
  assert.match(summary, /Omitted from this summary:.*diagnostics: 1.*findings: 2/);
});

test('HTML and multiline Markdown stay literal in each report field', () => {
  const title = '<img src="x"> @me\n\n![image](https://example.invalid)\r\n\r\n[link](url)';
  const summary = "line one\n\n</pre><script>_a_ *b* `c` ~~d~~ & 'x' \\";
  const report = summarize({
    findings: [{severity: 'high', title, summary, path: 'pkg/__init__.py', startLine: 1, endLine: 1}],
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
    [{usage}, '1,200 input (200 cached) · 50 output · **Estimated cost:** unavailable'],
    [{usage:{input_tokens:0,cached_input_tokens:0,output_tokens:0},estimatedCost:0,estimatedCostRange:{min:0,max:0}}, '0 input (0 cached) · 0 output · **Estimated cost:** $0.0000'],
    [{}, 'unavailable · **Estimated cost:** unavailable'],
  ] as const) {
    const summary = summarize(metrics, {provider:'amazon-bedrock'});
    assert.ok(summary.includes('**Configured provider:** <code>amazon-bedrock</code>'));
    assert.ok(summary.includes(`**Tokens:** ${expected}`));
  }
});
