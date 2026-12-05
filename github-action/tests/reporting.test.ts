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
  return resultSummary(result, parseInputs(name => inputs[name] ?? '', '/checkout'), {
    repository:'/checkout', scannedSha:'a'.repeat(40), analysisRef:'refs/heads/main', publishable:true, emptyDiff:false,
  });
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
});

test('multiline finding text cannot introduce Markdown, raw HTML or mentions', () => {
  const title = 'Title\n\n![preview](url)\r\n\r\n<img> @someone';
  const summary = summarize({findings:[{severity:'high', title, summary:'</pre>\n\n<script>'}]});
  assert.ok(summary.includes('Title&#10;&#10;!&#91;preview&#93;(url)&#13;&#10;&#13;&#10;&lt;img&gt; &#64;someone'));
  assert.ok(summary.includes('&lt;/pre&gt;&#10;&#10;&lt;script&gt;'));
  const lower = summary.toLowerCase();
  for (const fragment of ['<img', '<script', '@someone']) {
    assert.ok(!lower.includes(fragment), fragment);
  }
});

test('model, scope, source locations and diagnostics keep Markdown punctuation literal', () => {
  const text = '_name_ *bold* [link](url) `code` ~~text~~';
  const summary = summarize({
    errors:['error: ' + text],
    findings:[{severity:'high', title:'finding: ' + text, summary:'detail: ' + text, path:'pkg/__init__.py', startLine:12}],
  }, {model:'model: ' + text, paths:'src/__main__.py'});
  const escaped = '&#95;name&#95; &#42;bold&#42; &#91;link&#93;(url) &#96;code&#96; &#126;&#126;text&#126;&#126;';
  for (const prefix of ['error', 'finding', 'detail', 'model']) {
    assert.ok(summary.includes(prefix + ': ' + escaped), prefix);
  }
  assert.ok(summary.includes('src/&#95;&#95;main&#95;&#95;.py'));
  assert.ok(summary.includes('pkg/&#95;&#95;init&#95;&#95;.py:12'));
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
