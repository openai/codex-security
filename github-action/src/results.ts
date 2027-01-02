import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import type { Finding as CliFinding, FindingLocation, SeverityLevel } from '../../plugins/codex-security/mcp-app/src/models.ts';
import type { Target } from './targets.ts';
import { asRecord, isRecord } from './json.ts';
import { safeSourcePath, parseSarif } from './sarif.ts';

export const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, informational: 4 } satisfies Record<SeverityLevel, number>;
export type Severity = keyof typeof SEVERITY_RANK;
type Location = Required<Pick<FindingLocation, 'path' | 'startLine' | 'endLine'>>;
const identityFields = ['occurrenceId', 'ruleId', 'findingId', 'fingerprint'] as const;
const resultFields = [...identityFields, 'severity', 'path', 'startLine', 'endLine'] as const;
type ResultFields = Partial<Record<typeof resultFields[number], unknown>>;
export type Finding = Pick<CliFinding, 'title' | 'summary'> & ResultFields & {severity: Severity} &
  (Location | Partial<Record<keyof Location, never>>);
export interface ResultOptions extends Pick<Target, 'scannedSha' | 'diffBase' | 'publishable'> {
  stdout: string;
  resultsDirectory: string;
  exitCode: number | null;
  executionFailed?: boolean;
}
export function reportPaths(resultsDirectory = '', coverage = false) {
  return {
    resultsDirectory,
    manifestPath: resultsDirectory && join(resultsDirectory, 'scan-manifest.json'),
    jsonPath: resultsDirectory && join(resultsDirectory, 'findings.json'),
    coveragePath: coverage ? join(resultsDirectory, 'coverage.json') : '',
    sarifPath: '',
  };
}

export interface ScanResults {
  reportIdentity?: {id: string; status: string; target: Record<string, unknown>};
  sarifBytes?: Buffer;
  scanStatus: 'completed' | 'failed';
  policyStatus: 'passed' | 'failed' | 'not-evaluated';
  reportStatus: 'ready' | 'partial' | 'failed';
  findings: Finding[];
  scopeLimitations?: string[];
  deferredCount?: number;
  counts?: Record<Severity, number>;
  usage?: { input_tokens: number; cached_input_tokens: number; output_tokens: number };
  estimatedCost?: number;
  estimatedCostRange?: { min: number; max: number | null };
  paths: ReturnType<typeof reportPaths>;
  errors: string[];
  sarifUploadReady: boolean;
}

const REPORT_FILES = new Set(['scan-manifest.json', 'findings.json', 'coverage.json', 'exports/results.sarif'] as const);
export type ReportName = Parameters<typeof REPORT_FILES.has>[0];

/** Access only owned report files after the scanner exits; never follow links. */
async function processReportFile(root: string, name: ReportName, adapt?: (bytes: Buffer) => Buffer | undefined): Promise<Buffer> {
  if (!REPORT_FILES.has(name)) throw new Error('Unsupported report filename.');
  const absoluteRoot = resolve(root);
  if (await realpath(absoluteRoot) !== absoluteRoot) throw new Error('Report root must be canonical and cannot contain symlinks.');
  const rootInfo = await lstat(absoluteRoot);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) throw new Error('Report root is not a directory.');
  const path = join(absoluteRoot, name);
  const directory = dirname(path);
  if (directory !== absoluteRoot) {
    const info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || await realpath(directory) !== directory) throw new Error('Report directory contains a symlink or non-directory.');
  }
  const before = await lstat(path);
  if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1) throw new Error('Report must be a regular file without links.');
  const flags = constants.O_NOFOLLOW | constants.O_NONBLOCK;
  let writeDenied: Error | undefined;
  const file = await open(path, flags | (adapt ? constants.O_RDWR : constants.O_RDONLY)).catch((error: unknown) => {
    if (!adapt || !(error instanceof Error) || !('code' in error)) throw error;
    const {code} = error;
    if (code !== 'EACCES' && code !== 'EPERM' && code !== 'EROFS') throw error;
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

export function readReportFile(root: string, name: ReportName) {
  return processReportFile(root, name);
}

class SarifMismatch extends Error {}

function prepareSarif({resultsDirectory, scannedSha}: ResultOptions,
  {id: scanId, status, target}: NonNullable<ScanResults['reportIdentity']>, findings: Finding[]): Promise<Buffer> {
  return processReportFile(resultsDirectory, 'exports/results.sarif', (bytes) => {
    const sarif = parseSarif(bytes);
    const results: ResultFields[] = [];
    let changed = false;
    let schemaV1 = false;
    for (const run of sarif.runs) {
      const properties = asRecord(run.properties) ?? {};
      const current = properties.codexSecurityScanId;
      const legacy = asRecord(run.automationDetails)?.id;
      if (properties.codexSecuritySchemaVersion === '1.0') {
        schemaV1 = true;
        if (current === undefined && legacy === undefined) throw new SarifMismatch('Missing scan ID.');
      }
      // GitHub can add a category ending in "/" to an already identified export.
      const category = current === scanId && typeof legacy === 'string' && legacy.endsWith('/');
      if ((current !== undefined && current !== scanId) || (legacy !== undefined && legacy !== scanId && !category))
        throw new SarifMismatch('Scan ID does not match the manifest.');
      if (properties.codexSecurityTargetKind !== undefined && properties.codexSecurityTargetKind !== target.kind)
        throw new SarifMismatch('Target kind does not match the manifest.');
      const invocations = run.invocations;
      if (invocations !== undefined && (!Array.isArray(invocations) || invocations.some(invocation =>
        asRecord(invocation)?.executionSuccessful !== (status === 'completed'))))
        throw new SarifMismatch('Execution status does not match the manifest.');
      const provenance = run.versionControlProvenance;
      if (provenance !== undefined && (!Array.isArray(provenance) || provenance.some(entry =>
        !isRecord(entry) || (entry.revisionId !== undefined && entry.revisionId !== scannedSha))))
        throw new SarifMismatch('Revision does not match the scanned commit.');

      const {rules} = run.tool.driver;
      for (const {ruleId, ruleIndex, properties, partialFingerprints, locations} of run.results ?? []) {
        if (ruleId !== undefined && ruleIndex !== undefined && ruleIndex !== -1 &&
            (!isCount(ruleIndex) || !Array.isArray(rules) || asRecord(rules[ruleIndex])?.id !== ruleId))
          throw new SarifMismatch('Rule index does not match the result rule ID.');
        const {occurrenceId, findingId, severity} = asRecord(properties) ?? {};
        const fingerprint = asRecord(partialFingerprints)?.['codexSecurity/v1'];
        const primary = Array.isArray(locations) && asRecord(locations[0])?.physicalLocation;
        const {artifactLocation, region} = asRecord(primary) ?? {};
        const uri = asRecord(artifactLocation)?.uri;
        const {startLine, endLine} = asRecord(region) ?? {};
        results.push({occurrenceId, findingId, ruleId, fingerprint, severity,
          path: typeof uri === 'string' ? decodeURIComponent(uri) : undefined, startLine, endLine});
      }
      if (run.automationDetails !== undefined) {
        if (legacy === scanId) run.properties = {...properties, codexSecurityScanId: scanId};
        delete run.automationDetails;
        changed = true;
      }
    }
    if (results.length !== findings.length) throw new SarifMismatch('Result count does not match JSON findings.');
    // Both schema 1.0 exporters sort by occurrence, independently of JSON order.
    // Compare whole identities including duplicates, using shared fields for older reports.
    const fields = resultFields.filter(key =>
      findings.some(row => row[key] !== undefined) && results.some(row => row[key] !== undefined));
    const keys = (rows: ResultFields[]) => rows.map(row => {
      if (schemaV1 && identityFields.some(key => typeof row[key] !== 'string' || !row[key]))
        throw new SarifMismatch('Incomplete finding identity.');
      return JSON.stringify(fields.map(key => row[key]));
    }).sort();
    if (!isDeepStrictEqual(keys(results), keys(findings))) throw new SarifMismatch('Result identities or annotations do not match JSON findings.');
    return changed ? Buffer.from(JSON.stringify(sarif)) : undefined;
  });
}

function isSeverity(value: unknown): value is Severity {
  return typeof value === 'string' && Object.hasOwn(SEVERITY_RANK, value);
}

function isCount(value: unknown, min = 0): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= min;
}

function isAmount(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

export function readFinding(value: unknown): Finding {
  if (!isRecord(value) || typeof value.title !== 'string' || typeof value.summary !== 'string' ||
      !isRecord(value.severity) || !isSeverity(value.severity.level) || !Array.isArray(value.locations))
    throw new Error('CLI returned an invalid finding.');
  const {title, summary, occurrenceId, ruleId, findingId} = value;
  const finding = {title, summary, severity: value.severity.level, occurrenceId, ruleId, findingId,
    fingerprint: asRecord(value.fingerprints)?.primary};
  const locations: unknown[] = value.locations;
  if (!locations.length) return finding;
  const location = locations.find(item => isRecord(item) && item.role === 'root_control') ?? locations[0];
  if (!isRecord(location) || !safeSourcePath(location.path) || !isCount(location.startLine, 1) ||
      (location.endLine !== undefined && !isCount(location.endLine, location.startLine)))
    throw new Error('CLI finding has an unsafe source location for GitHub annotations.');
  return {...finding, path: location.path, startLine: location.startLine, endLine: location.endLine ?? location.startLine};
}

// Consume only the fields needed for GitHub reporting. The CLI owns the report contract.
export async function analyzeResults(options: ResultOptions): Promise<ScanResults> {
  const result: ScanResults = { scanStatus: 'failed', policyStatus: 'not-evaluated', reportStatus: 'failed', findings: [],
    paths: reportPaths(), errors: [], sarifUploadReady: false };
  function fail(message = 'CLI did not return a usable JSON scan result. See the CLI diagnostics.') {
    result.errors.push(message);
    return result;
  }

  let value;
  try { value = asRecord(JSON.parse(options.stdout)); } catch { return fail(); }
  if (!value) return fail();
  if (value.status === 'failed') return fail(typeof value.message === 'string' ? value.message : undefined);

  const {manifest, findings, coverage, warnings = []} = value;
  if (!isRecord(manifest) || !isRecord(manifest.scan) || !isRecord(manifest.scan.target) ||
      typeof manifest.scan.status !== 'string' || !isRecord(findings) || !Array.isArray(findings.findings) ||
      !isRecord(value.review ?? coverage) || (coverage != null && !isRecord(coverage)) ||
      !Array.isArray(warnings) || !warnings.every(item => typeof item === 'string')) return fail();
  if (value.scanDir !== options.resultsDirectory) return fail('CLI report directory does not match the private output directory.');

  const {id, status, target, review, scope} = manifest.scan;
  if (typeof id !== 'string' || !id || findings.scanId !== id || (coverage && coverage.scanId !== id))
    return fail('CLI scan reports do not identify the same scan.');
  const matches = options.diffBase === undefined
    ? target.kind === 'git_revision' && target.revision === options.scannedSha
    : target.kind === 'git_diff' && target.baseRevision === options.diffBase && target.headRevision === options.scannedSha;
  if (!matches) return fail('CLI scan revision does not match the requested checkout commit or diff range.');
  try {
    result.findings = findings.findings.map(readFinding);
  } catch (error) {
    return fail(error instanceof Error ? error.message : String(error));
  }

  const deferredCount = asRecord(value.review)?.deferredCount ?? asRecord(review)?.deferredCount;
  if (isCount(deferredCount)) result.deferredCount = deferredCount;
  else if (Array.isArray(coverage?.deferred)) result.deferredCount = coverage.deferred.length;
  const limitations = asRecord(scope)?.limitations;
  if (Array.isArray(limitations)) result.scopeLimitations = limitations.filter(item => typeof item === 'string');
  result.counts = { critical: 0, high: 0, medium: 0, low: 0, informational: 0 };
  for (const finding of result.findings) result.counts[finding.severity] += 1;
  const usage = asRecord(value.turn)?.usage;
  const {input_tokens, cached_input_tokens, output_tokens} = asRecord(usage) ?? {};
  if (isCount(input_tokens) && isCount(cached_input_tokens) && isCount(output_tokens) && cached_input_tokens <= input_tokens)
    result.usage = {input_tokens, cached_input_tokens, output_tokens};
  const {estimatedUsd, estimatedUsdRange: range} = asRecord(value.cost) ?? {};
  if (isAmount(estimatedUsd)) result.estimatedCost = estimatedUsd;
  if (isRecord(range) && isAmount(range.min) && (range.max === null || (isAmount(range.max) && range.max >= range.min)))
    result.estimatedCostRange = {...range, min: range.min, max: range.max};
  result.reportIdentity = {id, status, target};
  result.paths = reportPaths(options.resultsDirectory, coverage != null);
  // Execution and severity-policy outcomes come from the CLI, not coverage notes.
  // Target-change warnings still prevent publication of a changed checkout.
  if (!options.executionFailed && status === 'completed' && !warnings.length && (options.exitCode === 0 || options.exitCode === 1)) {
    result.scanStatus = 'completed';
    result.policyStatus = options.exitCode === 1 ? 'failed' : 'passed';
  } else result.errors.push('CLI did not complete successfully. See the CLI diagnostics.');
  for (const warning of warnings) result.errors.push(warning);
  const sarifPath = join(options.resultsDirectory, 'exports/results.sarif');
  if (value.sarifPath != null) {
    try {
      if (value.sarifPath !== sarifPath) throw new Error('SARIF path is outside the expected report location.');
      result.sarifBytes = await prepareSarif(options, result.reportIdentity, result.findings);
      result.paths.sarifPath = sarifPath;
    } catch (error) {
      const reason = error instanceof SarifMismatch ? error.message : 'Report is missing, unsafe, unreadable or invalid.';
      result.errors.push(`SARIF upload withheld. ${reason}`);
    }
  }
  result.reportStatus = result.paths.sarifPath ? 'ready' : 'partial';
  result.sarifUploadReady = result.scanStatus === 'completed' && result.reportStatus === 'ready' && options.publishable;
  return result;
}
