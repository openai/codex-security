import { mkdtemp, chmod, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { asRecord } from './json.ts';
import { type Finding, type ReportName, readFinding, readReportFile, type ScanResults } from './results.ts';
import type { Inputs } from './inputs.ts';

// Match the identities used for SARIF and the annotation fields, allowing diagnostic text to differ.
const annotation = ({identity, severity, path, startLine, endLine}: Finding) => [identity, severity, path, startLine, endLine];

export async function collectReports(result: ScanResults): Promise<Map<ReportName, Buffer>> {
  const reports = new Map<ReportName, Buffer>();
  const expected = result.reportIdentity;
  for (const [name, path] of [
    ['scan-manifest.json', result.paths.manifestPath], ['findings.json', result.paths.jsonPath],
    ['coverage.json', result.paths.coveragePath],
  ] as const) {
    if (!path) continue;
    const data = await readReportFile(result.paths.resultsDirectory, name);
    // Check the bytes being collected, independently of the CLI stdout envelope.
    let document;
    let annotations;
    try {
      document = asRecord(JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(data)));
      if (name === 'findings.json' && Array.isArray(document?.findings))
        annotations = document.findings.map(item => annotation(readFinding(item)));
    } catch (error) {
      throw new Error(`Invalid required report: ${name}. ${error instanceof Error ? error.message : String(error)}`);
    }
    const {scanId, documentType} = document ?? {};
    const scan = asRecord(document?.scan);
    const valid = name === 'scan-manifest.json'
      ? scan?.id === expected?.id && scan?.status === expected?.status && isDeepStrictEqual(scan?.target, expected?.target)
      : scanId === expected?.id && (name === 'findings.json'
        ? isDeepStrictEqual(annotations, result.findings.map(annotation)) : documentType === 'codex-security.coverage');
    if (!expected || !valid)
      throw new Error(`Required report is invalid or belongs to a different scan: ${name}.`);
    reports.set(name, data);
  }
  // Stage the exact bytes checked by prepareSarif, including any legacy ID migration.
  if (result.sarifBytes) reports.set('exports/results.sarif', result.sarifBytes);
  return reports;
}
export async function uploadReports(reports: ReadonlyMap<ReportName, Buffer>, inputs: Inputs, tempRoot: string): Promise<number | undefined> {
  if (!reports.size) throw new Error('Artifact upload requested, but no validated reports are available.');
  const staging = await mkdtemp(join(tempRoot, 'codex-security-upload-'));
  try {
    await chmod(staging, 0o700);
    const files: string[] = [];
    for (const [name, bytes] of reports) {
      const dest = join(staging, name === 'exports/results.sarif' ? 'results.sarif' : name);
      await writeFile(dest, bytes, {mode: 0o600, flag: 'wx'});
      files.push(dest);
    }
    const { default: client } = await import('@actions/artifact');
    const artifact = await client.uploadArtifact(inputs.artifactName, files, staging, {retentionDays: inputs.retentionDays, compressionLevel: 0});
    return artifact.id;
  } finally { await rm(staging, {recursive: true, force: true}); }
}
