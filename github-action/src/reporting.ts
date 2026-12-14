import * as core from '@actions/core';
import type { Inputs } from './inputs.ts';
import type { Target } from './targets.ts';
import type { ScanResults } from './results.ts';

export function plain(value: string, limit?: number): string {
  const text = value.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '');
  const prefix = text.slice(0, limit);
  // A two-unit code point starting at the last included unit spans the cut.
  const codePoint = text.codePointAt(prefix.length - 1);
  return codePoint !== undefined && codePoint > 0xffff ? prefix.slice(0, -1) : prefix;
}
const entities: Record<string, string> = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'};
function html(value: string, pattern = /[&<>"'@\r\n\\`*_\[\]~]/g): string {
  // Inline HTML still parses Markdown; entities keep report fields literal.
  return value.replace(pattern, character => entities[character] ?? `&#${character.charCodeAt(0)};`);
}

const SUMMARY_BYTES = 58_000;

export function failureSummary(message: string): string {
  const pre = (text: string) => `<pre>${html(text, /[&<>@]/g)}</pre>`;
  const block = message.length <= SUMMARY_BYTES && pre(message);
  if (block && Buffer.byteLength(block) <= SUMMARY_BYTES) return block;
  return `${pre(plain(message, 4000))}\n\nSee the action logs for the full diagnostic.`;
}

export function resultTitle(result: ScanResults, inputs: Inputs): string {
  if (result.scanStatus !== 'completed') return 'Scan could not complete.';
  if (result.reportStatus === 'failed') return 'Scan completed, but required reporting failed.';
  if (result.policyStatus === 'failed') return 'Scan completed. Findings meet the configured failure threshold.';
  if (inputs.failOnSeverity === 'none') return 'Scan completed. Findings are reported without failing the job.';
  return 'Scan completed. No findings meet the failure threshold.';
}
export function formatEstimatedCost(result: ScanResults): string {
  const range = result.estimatedCostRange;
  if (range && range.max !== range.min) {
    const lower = `$${range.min.toFixed(4)}`;
    if (range.max === null) return `${lower} (upper estimate unavailable)`;
    const upper = `$${range.max.toFixed(4)}`;
    return lower === upper ? lower : `${lower}–${upper}`;
  }
  return result.estimatedCost === undefined ? 'unavailable' : `$${result.estimatedCost.toFixed(4)}`;
}

export function resultSummary(result: ScanResults, inputs: Inputs, target: Target, artifactUrl?: string): string {
  const esc = (value: string, limit = 4000) => html(plain(value, limit));
  const code = (value: string) => `<code>${esc(value)}</code>`;
  const counts = result.counts ? Object.entries(result.counts).map(([level, count]) => `${level}: ${count}`).join(' · ') : 'unavailable';
  const usage = result.usage;
  const tokens = usage ? `${usage.input_tokens.toLocaleString('en-US')} input (${usage.cached_input_tokens.toLocaleString('en-US')} cached) · ${usage.output_tokens.toLocaleString('en-US')} output` : 'unavailable';
  const parts = [
    `**Scan:** ${result.scanStatus} · **Findings policy:** ${result.policyStatus} · **Report:** ${result.reportStatus}`,
    ...(artifactUrl ? [`**Reports:** <a href="${html(artifactUrl)}">${esc(inputs.artifactName)}</a> · Retention: up to ${inputs.retentionDays} days.`] : []),
    `**Findings:** ${counts}`,
    `**Deferred review items:** ${result.deferredCount ?? 'unavailable'}`,
    `**Scope:** ${inputs.scope}${inputs.paths.length ? ` ${code(inputs.paths.join(', '))}` : ''} · **Mode:** ${inputs.mode}`,
    `**Commit:** ${code(target.scannedSha)}`,
    `**Configured provider:** ${code(inputs.provider)} · **Model:** ${code(inputs.model)} · **Reasoning effort:** ${code(inputs.effort)}`,
    `**Tokens:** ${tokens} · **Estimated cost:** ${formatEstimatedCost(result)}`,
    `**Failure threshold:** ${inputs.failOnSeverity === 'none' ? 'report-only findings' : inputs.failOnSeverity + ' and above'}. Findings at or above the configured threshold fail the action. Scanner and required reporting errors also fail the action.`,
    ...(inputs.maxCost !== undefined ? [`**Stop threshold:** $${inputs.maxCost} (estimated; in-flight requests can exceed it)`] : []),
    'Applicable root and nested SECURITY.md policy is discovered by the scanner.',
  ];
  const notices = [];
  if (result.reportStatus === 'partial') notices.push('SARIF report is unavailable; scan results and other reports are still available.');
  if (result.scanStatus !== 'completed') notices.push('**Scan execution failed. Retained findings may be incomplete, and absence of findings is inconclusive.**');
  const footer = 'Use the action outputs for full JSON and SARIF. Upload SARIF only when sarif-upload-ready is true. Reports can contain source code and vulnerability details.';
  const notes = result.scopeLimitations ?? [];
  const omitted = {metadata: parts.length, diagnostics: result.errors.length, findings: result.findings.length, 'scope limitations': notes.length};
  const blocks: {kind: keyof typeof omitted, text: string}[] = [];
  // Preserve failure and SARIF warnings even when the scope notes fill the summary.
  let remaining = SUMMARY_BYTES - Buffer.byteLength([...notices, footer].join('\n\n'));
  function append(kind: keyof typeof omitted, text: string) {
    const bytes = Buffer.byteLength(text) + 2; // Include the blank line before the next block.
    if (bytes > remaining) return false;
    remaining -= bytes;
    blocks.push({kind, text});
    omitted[kind]--;
    return true;
  }
  for (const part of parts) append('metadata', part);
  for (const [index, note] of notes.entries()) {
    if (!append('scope limitations', (index ? '' : '**Scope limitations**\n\n') + `- ${esc(note)}`)) break;
  }
  const noticeIndex = blocks.length;
  for (const error of result.errors.slice(0, 10)) append('diagnostics', `<pre>${esc(error)}</pre>`);
  for (const finding of result.findings.slice(0, 30)) {
    const block = `<h3>${finding.severity.toUpperCase()}: ${esc(finding.title, 200)}</h3>\n\n<code>${esc(finding.path ?? 'No source location')}:${finding.startLine ?? '?'}</code>\n\n<pre>${esc(finding.summary, 1200)}</pre>`;
    if (!append('findings', block)) break;
  }
  // Make room for a notice only when needed, removing whole blocks and counting them too.
  for (;;) {
    const counts = Object.entries(omitted).filter(([,count]) => count > 0).map(([kind,count]) => `${kind}: ${count}`);
    const notice = counts.length ? `**Omitted from this summary:** ${counts.join(' · ')}\n\n` : '';
    if (Buffer.byteLength(notice) <= remaining) {
      const kept = blocks.map(block => block.text);
      kept.splice(noticeIndex, 0, ...notices);
      return [...kept, notice + footer].join('\n\n');
    }
    const last = blocks.pop()!;
    remaining += Buffer.byteLength(last.text) + 2;
    omitted[last.kind]++;
  }
}

export function emitAnnotations(result: ScanResults): void {
  for (const finding of result.findings.slice(0, 50)) {
    const message = plain(finding.summary, 4000);
    const props = {title: plain(`${finding.severity.toUpperCase()}: ${finding.title}`, 200), file: finding.path,
      startLine: finding.startLine, endLine: finding.endLine};
    core.warning(message, props);
  }
  if (result.findings.length > 50) core.notice('Additional findings are available in the job summary and reports.');
}
