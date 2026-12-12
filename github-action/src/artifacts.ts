import { mkdtemp, chmod, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { readReportFile, type ScanResults } from './results.ts';
import type { Inputs } from './inputs.ts';

export async function collectReports(result: ScanResults): Promise<Map<string, Buffer>> {
  const reports = new Map<string, Buffer>();
  const expected = result.reportIdentity;
  for (const [name, path] of [
    ['scan-manifest.json', result.paths.manifestPath], ['findings.json', result.paths.jsonPath],
    ['coverage.json', result.paths.coveragePath], ['exports/results.sarif', result.paths.sarifPath],
  ]) {
    if (!path) continue;
    const data = await readReportFile(result.paths.resultsDirectory, name);
    if (name !== 'exports/results.sarif') {
      // Check the bytes being collected, independently of the CLI stdout envelope.
      let document;
      try {
        document = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(data));
      } catch (error) {
        throw new Error(`Invalid required report: ${name}. ${error instanceof Error ? error.message : String(error)}`);
      }
      const scanId = name === 'scan-manifest.json' ? document?.scan?.id : document?.scanId;
      const valid = name === 'findings.json' ? Array.isArray(document?.findings) && document.findings.length === result.findings.length
        : name === 'scan-manifest.json' ? document?.scan?.status === expected?.status && isDeepStrictEqual(document?.scan?.target, expected?.target)
        : document?.documentType === 'codex-security.coverage';
      if (!valid || !expected || scanId !== expected.id)
        throw new Error(`Required report is invalid or belongs to a different scan: ${name}.`);
    }
    reports.set(name, data);
  }
  return reports;
}
export async function uploadReports(reports: Map<string, Buffer>, inputs: Inputs, tempRoot: string): Promise<number | undefined> {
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
    const { DefaultArtifactClient } = await import('@actions/artifact');
    const artifact = await new DefaultArtifactClient().uploadArtifact(inputs.artifactName, files, staging, {retentionDays: inputs.retentionDays, compressionLevel: 0});
    return artifact.id;
  } finally { await rm(staging, {recursive: true, force: true}); }
}
