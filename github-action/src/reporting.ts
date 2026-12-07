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
const namedEntities: Record<string, string> = {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'};
function html(value: string, context: 'inline' | 'block' = 'inline'): string {
  // Inline HTML still parses Markdown; entities keep report fields literal.
  const pattern = context === 'inline' ? /[&<>@"'\r\n\\`*_\[\]~]/g : /[&<>@]/g;
  return value.replace(pattern, character => namedEntities[character] ?? `&#${character.charCodeAt(0)};`);
}
export function resultTitle(result: ScanResults, inputs: Inputs): string {
  if (result.scanStatus !== 'completed') return 'Scan could not complete.';
  if (result.reportStatus === 'failed') return 'Scan completed, but required reporting failed.';
  if (result.policyStatus === 'failed') return 'Scan completed. Findings meet the configured failure threshold.';
  if (inputs.failOnSeverity === 'none') return 'Scan completed. Findings are reported without failing the job.';
  return 'Scan completed. No findings meet the failure threshold.';
}
export const STEP_SUMMARY_BYTES = 1024 * 1024;

export function failureSummary(message: string, maxBytes: number): string {
  const pre = (text: string) => `<pre>${html(text, 'block')}</pre>`;
  if (message.length <= maxBytes) {
    const complete = pre(message);
    if (Buffer.byteLength(complete) <= maxBytes) return complete;
  }
  return `${pre(plain(message, 4000))}\n\nSee the action logs for the full diagnostic.`;
}

export function resultSummary(result: ScanResults, inputs: Inputs, target: Target, artifactUrl?: string, maxBytes = STEP_SUMMARY_BYTES): string {
  const esc = (value: string, limit = 4000) => html(plain(value, limit));
  const counts = result.counts ? Object.entries(result.counts).map(([level, count]) => `${level}: ${count}`).join(' · ') : 'unavailable';
  const usage = result.usage;
  const tokens = usage ? `${usage.input_tokens.toLocaleString('en-US')} input (${usage.cached_input_tokens.toLocaleString('en-US')} cached) · ${usage.output_tokens.toLocaleString('en-US')} output` : 'unavailable';
  const range = result.estimatedCostRange;
  const cost = range && range.max !== range.min
    ? range.max === null ? `$${range.min.toFixed(4)} (upper estimate unavailable)` : `$${range.min.toFixed(4)}–$${range.max.toFixed(4)}`
    : result.estimatedCost === undefined ? 'unavailable' : `$${result.estimatedCost.toFixed(4)}`;
  const parts = [
    `**Scan:** ${result.scanStatus} · **Findings policy:** ${result.policyStatus} · **Report:** ${result.reportStatus}`,
    ...(artifactUrl ? [`**Reports:** <a href="${html(artifactUrl)}">${esc(inputs.artifactName)}</a> · Retention: up to ${inputs.retentionDays} days.`] : []),
    `**Findings:** ${counts}`,
    `**Scope:** ${inputs.scope}${inputs.paths.length ? ` <code>${esc(inputs.paths.join(', '))}</code>` : ''} · **Mode:** ${inputs.mode}`,
    `**Commit:** <code>${target.scannedSha}</code>`,
    `**Configured provider:** <code>${esc(inputs.provider)}</code> · **Model:** <code>${esc(inputs.model)}</code> · **Reasoning effort:** ${esc(inputs.effort)}`,
    `**Tokens:** ${tokens} · **Estimated cost:** ${cost}`,
    `**Failure threshold:** ${inputs.failOnSeverity === 'none' ? 'report-only findings' : inputs.failOnSeverity + ' and above'}. Findings at or above the configured threshold fail the action. Scanner and required reporting errors also fail the action.`,
    ...(inputs.maxCost !== undefined ? [`**Stop threshold:** $${inputs.maxCost} (estimated; in-flight requests can exceed it)`] : []),
    'Applicable root and nested SECURITY.md policy is discovered by the scanner.',
  ];
  const statusNotes: string[] = [];
  if (result.reportStatus === 'partial' || (result.paths.jsonPath && !result.paths.sarifPath))
    statusNotes.push('SARIF report is unavailable; scan results and other reports are still available.');
  if (result.scanStatus !== 'completed') statusNotes.push('**Scan execution failed. Retained findings are shown below; absence of findings is inconclusive.**');
  const ready = result.reportStatus === 'ready';
  const footer = (ready ? 'Use the action outputs for full JSON and SARIF.' : 'Check the action outputs for available reports.') +
    ' Upload SARIF only when sarif-upload-ready is true. Reports can contain source code and vulnerability details.';
  const omittedFindings = (count: number) =>
    `${count} additional ${count === 1 ? 'finding is' : 'findings are'} ${ready ? 'available in the JSON/SARIF reports' : 'omitted from this summary'}.`;
  const notes = result.scopeLimitations ?? [];
  const omitted = {metadata: parts.length, diagnostics: result.errors.length, findings: result.findings.length, notes: notes.length};
  type Kind = keyof typeof omitted;
  const blocks: {kind: Kind, text: string, size: number}[] = [];
  let bytes = Buffer.byteLength([...statusNotes, footer].join('\n\n'));
  function append(kind: Kind, text: string): boolean {
    const size = Buffer.byteLength(text) + 2;
    if (bytes + size > maxBytes) return false;
    blocks.push({kind, text, size});
    omitted[kind]--;
    bytes += size;
    return true;
  }
  for (const part of parts) append('metadata', part);
  for (const error of result.errors.slice(0, 10)) {
    append('diagnostics', `<pre>${esc(error)}</pre>`);
  }
  for (const finding of result.findings.slice(0, 30)) {
    append('findings', `<h3>${finding.severity.toUpperCase()}: ${esc(finding.title, 200)}</h3>\n\n<code>${esc(finding.path ?? 'No source location')}:${finding.startLine ?? '?'}</code>\n\n<pre>${esc(finding.summary, 1200)}</pre>`);
  }
  for (const [index, note] of notes.entries()) {
    if (!append('notes', (index ? '' : '**Scope limitations**\n\n') + `- ${esc(note)}`)) break;
  }

  // Keep the complete report on exact fits. Make room for notices only when needed.
  function notices() {
    const messages: string[] = [];
    if (omitted.findings) messages.push(omittedFindings(omitted.findings));
    if (omitted.diagnostics) messages.push(`Diagnostics omitted from this summary: ${omitted.diagnostics}. See the action logs.`);
    if (omitted.notes) messages.push(`Scope limitations omitted from this summary: ${omitted.notes}.`);
    if (omitted.metadata) messages.push('Some scan metadata is omitted from this summary.');
    return messages;
  }
  while (blocks.length && bytes + Buffer.byteLength([...notices(), ''].join('\n\n')) > maxBytes) {
    const block = blocks.pop()!;
    bytes -= block.size;
    omitted[block.kind]++;
  }
  return [...statusNotes, ...blocks.map(block => block.text), ...notices(), footer].join('\n\n');
}

export function emitAnnotations(result: ScanResults): void {
  for (const finding of result.findings.slice(0, 50)) {
    const message = plain(finding.summary, 4000);
    const props = {title: plain(`${finding.severity.toUpperCase()}: ${finding.title}`, 200), file: finding.path,
      startLine: finding.startLine, endLine: finding.endLine};
    core.warning(message, props);
  }
  if (result.findings.length > 50) core.notice('Showing the first 50 annotations. Check the action outputs for available reports.');
}
