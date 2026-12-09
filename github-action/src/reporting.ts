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
function html(value: string): string {
  // Inline HTML still parses Markdown; entities keep report fields literal.
  return value.replace(/[&<>"'@\r\n\\`*_\[\]~]/g, character => entities[character] ?? `&#${character.charCodeAt(0)};`);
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
  if (result.scopeLimitations?.length) {
    parts.push('**Scope limitations**\n\n' + result.scopeLimitations.map(note => `- ${esc(note)}`).join('\n'));
  }
  if (result.reportStatus === 'partial') parts.push('SARIF report is unavailable; scan results and other reports are still available.');
  if (result.scanStatus !== 'completed') parts.push('**Scan execution failed. Retained findings are shown below; absence of findings is inconclusive.**');
  for (const error of result.errors.slice(0, 10)) parts.push(`<pre>${esc(error)}</pre>`);
  const shown = result.findings.slice(0, 30);
  for (const finding of shown) {
    parts.push(`<h3>${finding.severity.toUpperCase()}: ${esc(finding.title, 200)}</h3>\n\n<code>${esc(finding.path ?? 'No source location')}:${finding.startLine ?? '?'}</code>\n\n<pre>${esc(finding.summary, 1200)}</pre>`);
  }
  const additional = result.findings.length - shown.length;
  if (additional > 0) parts.push(`${additional} additional ${additional === 1 ? 'finding is' : 'findings are'} available in the JSON/SARIF reports.`);
  parts.push('Use the action outputs for full JSON and SARIF. Upload SARIF only when sarif-upload-ready is true. Reports can contain source code and vulnerability details.');
  const buffer = Buffer.alloc(58_000);
  const length = buffer.write(parts.join('\n\n')); // Buffer.write ends on a UTF-8 boundary.
  return buffer.toString('utf8', 0, length);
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
