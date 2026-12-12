import type { ExternalFinding } from "../../src/external-findings.js";
import { projectStoredFinding } from "../../src/stored-finding-projection.js";

export function projectPersistedFinding(
  provider: string,
  finding: ExternalFinding,
) {
  const row = {
    provider,
    sourceFindingId: finding.source_finding_id,
    evidence: JSON.parse(JSON.stringify(finding.evidence)),
  };
  return projectStoredFinding(row, []);
}
