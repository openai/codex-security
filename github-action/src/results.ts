import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { isRecord, safeSourcePath, parseSarif } from './sarif.ts';

export const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 };
export type Severity = keyof typeof SEVERITY_RANK;
export type ScanStatus = 'completed' | 'failed' | 'skipped';
export type PolicyStatus = 'passed' | 'failed' | 'not-evaluated';
export type ReportStatus = 'ready' | 'partial' | 'failed';
export interface Finding {
  severity: Severity;
  title: string;
  summary: string;
  path?: string;
  startLine?: number;
  endLine?: number;
}
export interface ResultOptions {
  stdout: string;
  resultsDirectory: string;
  scannedSha: string;
  diffBase?: string;
  exitCode: number | null;
  executionFailed?: boolean;
  publishable: boolean;
}
export interface ResultPaths {
  resultsDirectory: string;
  manifestPath: string;
  jsonPath: string;
  coveragePath: string;
  sarifPath: string;
}
export interface ScanResults {
  reportIdentity?: {id: string; status: string; target: unknown};
  scanStatus: ScanStatus;
  policyStatus: PolicyStatus;
  reportStatus: ReportStatus;
  findings: Finding[];
  scopeLimitations?: string[];
  deferredCount?: number;
  counts?: Record<Severity, number>;
  usage?: { input_tokens: number; cached_input_tokens: number; output_tokens: number };
  estimatedCost?: number;
  estimatedCostRange?: { min: number; max: number | null };
  paths: ResultPaths;
  errors: string[];
  sarifUploadReady: boolean;
}

const REPORT_FILES = new Set(['scan-manifest.json', 'findings.json', 'coverage.json', 'exports/results.sarif']);

/** Access only owned report files after the scanner exits; never follow links. */
async function processReportFile(root: string, name: string, adapt?: (bytes: Buffer) => Buffer | undefined): Promise<Buffer> {
  if (!REPORT_FILES.has(name)) throw new Error('Unsupported report filename.');
  const absoluteRoot = resolve(root);
  if (await realpath(absoluteRoot) !== absoluteRoot) throw new Error('Report root must be canonical and cannot contain symlinks.');
  const rootInfo = await lstat(absoluteRoot);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) throw new Error('Report root is not a directory.');
  const components = name.split('/');
  let directory = absoluteRoot;
  for (const part of components.slice(0, -1)) {
    directory = join(directory, part);
    const info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || await realpath(directory) !== directory) throw new Error('Report directory contains a symlink or non-directory.');
  }
  const path = join(absoluteRoot, name);
  const before = await lstat(path);
  if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1) throw new Error('Report must be a regular file without links.');
  const flags = constants.O_NOFOLLOW | constants.O_NONBLOCK;
  let writeDenied: Error | undefined;
  const file = await open(path, flags | (adapt ? constants.O_RDWR : constants.O_RDONLY)).catch(error => {
    if (!adapt || !['EACCES', 'EPERM', 'EROFS'].includes(error.code)) throw error;
    writeDenied = error;
    return open(path, flags | constants.O_RDONLY);
  });
  try {
    const opened = await file.stat();
    if (!opened.isFile() || opened.nlink !== 1 || opened.dev !== before.dev || opened.ino !== before.ino) throw new Error('Report changed while opening.');
    const bytes = await file.readFile();
    const after = await file.stat();
    if (bytes.length !== opened.size || after.size !== opened.size || after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs ||
        await realpath(path) !== path) throw new Error('Report changed while reading.');
    const prepared = adapt?.(bytes);
    if (prepared) {
      if (writeDenied) throw writeDenied;
      let offset = 0;
      while (offset < prepared.length) {
        const { bytesWritten } = await file.write(prepared, offset, prepared.length - offset, offset);
        if (!bytesWritten) throw new Error('Report could not be rewritten.');
        offset += bytesWritten;
      }
      await file.truncate(prepared.length);
    }
    return prepared ?? bytes;
  } finally { await file.close(); }
}

export async function readReportFile(root: string, name: string): Promise<Buffer> {
  return processReportFile(root, name);
}

async function prepareSarif(root: string, scanId: string): Promise<void> {
  await processReportFile(root, 'exports/results.sarif', (bytes) => {
    const sarif = parseSarif(bytes);
    // Migrate older CLI scan IDs so upload-sarif can assign the workflow category.
    let changed = false;
    for (const run of sarif.runs) {
      if (run.automationDetails === undefined) continue;
      const details = run.automationDetails;
      if (isRecord(details) && typeof details.id === 'string') {
        const properties = isRecord(run.properties) ? run.properties : {};
        properties.codexSecurityScanId ??= details.id;
        run.properties = properties;
      }
      delete run.automationDetails;
      changed = true;
    }
    for (const run of sarif.runs) {
      if (!isRecord(run) || !isRecord(run.properties)) continue;
      const id = run.properties.codexSecurityScanId;
      if (id !== undefined && id !== scanId) throw new Error('SARIF scan ID does not match the manifest.');
    }
    if (changed) return Buffer.from(JSON.stringify(sarif));
  });
}

function isSeverity(value: unknown): value is Severity {
  return typeof value === 'string' && Object.hasOwn(SEVERITY_RANK, value);
}

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isAmount(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function readFinding(value: unknown): Finding {
  if (!isRecord(value) || typeof value.title !== 'string' || typeof value.summary !== 'string' ||
      !isRecord(value.severity) || !isSeverity(value.severity.level) || !Array.isArray(value.locations))
    throw new Error('CLI returned an invalid finding.');
  const finding = {title: value.title, summary: value.summary, severity: value.severity.level};
  const locations: unknown[] = value.locations;
  if (!locations.length) return finding;
  const location = locations.find(item => isRecord(item) && item.role === 'root_control') ?? locations[0];
  if (!isRecord(location) || !safeSourcePath(location.path) || !isCount(location.startLine) || location.startLine < 1 ||
      (location.endLine !== undefined && (!isCount(location.endLine) || location.endLine < location.startLine)))
    throw new Error('CLI finding has an unsafe source location for GitHub annotations.');
  return {...finding, path: location.path, startLine: location.startLine, endLine: location.endLine ?? location.startLine};
}

// Consume only the fields needed for GitHub reporting. The CLI owns the report contract.
export async function analyzeResults(options: ResultOptions): Promise<ScanResults> {
  const result: ScanResults = { scanStatus: 'failed', policyStatus: 'not-evaluated', reportStatus: 'failed', findings: [],
    paths: { resultsDirectory: '', manifestPath: '', jsonPath: '', coveragePath: '', sarifPath: '' }, errors: [],
    sarifUploadReady: false };
  let value: unknown;
  try { value = JSON.parse(options.stdout); } catch { /* handled below */ }
  if (isRecord(value) && value.status === 'failed' && typeof value.message === 'string') {
    result.errors.push(value.message);
    return result;
  }
  if (!isRecord(value) || !isRecord(value.manifest) || !isRecord(value.manifest.scan) ||
      !isRecord(value.manifest.scan.target) || typeof value.manifest.scan.status !== 'string' ||
      !isRecord(value.findings) || !Array.isArray(value.findings.findings) ||
      !isRecord(value.review ?? value.coverage) || (value.coverage != null && !isRecord(value.coverage)) ||
      (value.warnings !== undefined && (!Array.isArray(value.warnings) || !value.warnings.every(item => typeof item === 'string')))) {
    result.errors.push('CLI did not return a usable JSON scan result. See the CLI diagnostics.');
    return result;
  }
  if (value.scanDir !== options.resultsDirectory) {
    result.errors.push('CLI report directory does not match the private output directory.');
    return result;
  }
  const {id, status, target} = value.manifest.scan;
  if (typeof id !== 'string' || !id || value.findings.scanId !== id || (value.coverage && value.coverage.scanId !== id)) {
    result.errors.push('CLI scan reports do not identify the same scan.');
    return result;
  }
  const matches = options.diffBase === undefined
    ? target.kind === 'git_revision' && target.revision === options.scannedSha
    : target.kind === 'git_diff' && target.baseRevision === options.diffBase && target.headRevision === options.scannedSha;
  if (!matches) {
    result.errors.push('CLI scan revision does not match the requested checkout commit or diff range.');
    return result;
  }
  try {
    result.findings = value.findings.findings.map(readFinding);
  } catch (error) {
    result.errors.push(error instanceof Error ? error.message : String(error));
    return result;
  }
  const {review, scope} = value.manifest.scan;
  const deferredCount = (isRecord(value.review) ? value.review.deferredCount : undefined) ??
    (isRecord(review) ? review.deferredCount : undefined);
  if (isCount(deferredCount)) result.deferredCount = deferredCount;
  else if (Array.isArray(value.coverage?.deferred)) result.deferredCount = value.coverage.deferred.length;
  if (isRecord(scope) && Array.isArray(scope.limitations))
    result.scopeLimitations = scope.limitations.filter(item => typeof item === 'string');
  result.counts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
  for (const finding of result.findings) result.counts[finding.severity] += 1;
  if (isRecord(value.turn) && isRecord(value.turn.usage)) {
    const {input_tokens, cached_input_tokens, output_tokens} = value.turn.usage;
    if (isCount(input_tokens) && isCount(cached_input_tokens) && isCount(output_tokens) && cached_input_tokens <= input_tokens)
      result.usage = {input_tokens, cached_input_tokens, output_tokens};
  }
  if (isRecord(value.cost)) {
    const {estimatedUsd: estimate, estimatedUsdRange: range} = value.cost;
    if (isAmount(estimate)) result.estimatedCost = estimate;
    if (isRecord(range) && isAmount(range.min) && (range.max === null || (isAmount(range.max) && range.max >= range.min)))
      result.estimatedCostRange = {...range, min: range.min, max: range.max};
  }
  result.reportIdentity = {id, status, target};
  result.paths = {resultsDirectory: options.resultsDirectory, manifestPath: join(options.resultsDirectory, 'scan-manifest.json'),
    jsonPath: join(options.resultsDirectory, 'findings.json'), coveragePath: value.coverage ? join(options.resultsDirectory, 'coverage.json') : '', sarifPath: ''};
  const warnings: string[] = value.warnings ?? [];
  // Execution and severity-policy outcomes come from the CLI, not coverage notes.
  // Target-change warnings still prevent publication of a changed checkout.
  if (options.executionFailed || status !== 'completed' || warnings.length > 0 ||
      (options.exitCode !== 0 && options.exitCode !== 1)) {
    result.errors.push('CLI did not complete successfully. See the CLI diagnostics.');
  } else {
    result.scanStatus = 'completed';
    result.policyStatus = options.exitCode === 1 ? 'failed' : 'passed';
  }
  result.errors.push(...warnings);
  const sarifPath = join(options.resultsDirectory, 'exports/results.sarif');
  if (value.sarifPath != null) {
    try {
      if (value.sarifPath !== sarifPath) throw new Error('SARIF path is outside the expected report location.');
      await prepareSarif(options.resultsDirectory, id);
      result.paths.sarifPath = sarifPath;
    } catch { result.errors.push('SARIF report is missing, unsafe, unreadable, or from a different scan.'); }
  }
  result.reportStatus = result.paths.sarifPath ? 'ready' : 'partial';
  result.sarifUploadReady = result.scanStatus === 'completed' && result.reportStatus === 'ready' && options.publishable;
  return result;
}
